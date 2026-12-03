# Bricklayer Architecture

## 1. Architecture summary

Bricklayer uses a **modular monolith** for its control plane, a lightweight Go agent, and a React web application.

| Layer | Technology |
|---|---|
| API/control plane | Go |
| Background worker | Go |
| Agent | Go |
| Web | React, TypeScript, Vite, Tailwind |
| Database | PostgreSQL |
| API style | REST/JSON |
| Contract | OpenAPI 3.1 |
| Job queue | PostgreSQL-backed |
| Discovery | Agent + SSH |
| Remediation | Native adapter + Ansible adapter |
| Initial deployment | Docker Compose |
| Future deployment | Helm |

Avoid microservices, Redis, NATS and a graph database in the MVP unless measured requirements justify them.

## 2. Logical architecture

```mermaid
flowchart TB
  USER[Platform Engineer]
  WEB[React Web UI]
  API[Go API]
  WORKER[Go Worker]
  DB[(PostgreSQL)]

  subgraph DOMAIN[Bricklayer Domain Modules]
    IAM[Identity and RBAC]
    ORG[Organisation and Environment]
    INV[Inventory]
    OBS[Observations]
    POLICY[Policies and Drift]
    FIND[Findings]
    REM[Remediation Orchestrator]
    AUDIT[Audit and Verification]
  end

  subgraph DISCOVERY[Discovery]
    AGENT[Go Agent]
    SSH[SSH Connector]
  end

  subgraph EXEC[Execution Adapters]
    NATIVE[Native Adapter]
    ANSIBLE[Ansible Adapter]
  end

  HOSTS[Managed Linux Servers]

  USER --> WEB --> API
  API --> DOMAIN
  DOMAIN --> DB
  API --> WORKER
  WORKER --> AGENT
  WORKER --> SSH
  AGENT --> HOSTS
  SSH --> HOSTS
  REM --> NATIVE
  REM --> ANSIBLE
  NATIVE --> HOSTS
  ANSIBLE --> HOSTS
  AUDIT --> DB
```

## 3. Backend module boundaries

- `auth`: authentication, sessions, API credentials.
- `organisations`: tenant and membership management.
- `environments`: environment metadata and resource grouping.
- `resources`: resource registry and relationships.
- `discovery`: discovery orchestration and connectors.
- `observations`: ingestion, normalisation and retention.
- `policies`: policy definitions, versions and evaluation.
- `findings`: finding lifecycle and evidence.
- `remediation`: plans, action registry and orchestration.
- `approvals`: approval decisions and policy enforcement.
- `executions`: adapter invocation and execution records.
- `audit`: append-only application audit events.
- `jobs`: durable background jobs.
- `platform`: configuration, logging, database, HTTP and telemetry.

Domain modules should not reach into another module's private implementation. Expose service interfaces and keep package dependencies acyclic.

## 4. Discovery architecture

Both discovery paths must produce the same normalised resource and observation model.

### Agent path
- Agent is installed on a managed host.
- Agent enrolls using a short-lived, single-use token.
- Agent receives a unique revocable identity.
- Agent sends outbound HTTPS heartbeat and observations.
- Agent polls for explicitly authorised tasks.
- Agent submits task results.

### SSH path
- Administrator supplies a one-time password or private key and a pinned host public key.
- The API validates the host key and connects with bounded connection and command timeouts.
- The API runs a fixed, read-only discovery command set.
- Results are normalised into observations.
- Credential material is held only for the request and is never persisted.

### Resource identity
Prefer machine ID, cloud instance ID and hardware UUID where available. Hostname and IP are mutable and are not sufficient as permanent identity. If confidence is low, flag a possible duplicate rather than silently merging.

## 5. Job processing

Use PostgreSQL-backed jobs initially.

Requirements:
- Atomic job claiming, e.g. using `FOR UPDATE SKIP LOCKED`.
- Lease/lock expiry.
- Retry count and backoff.
- Dead-letter or terminal failure state.
- Idempotency keys for externally visible actions.
- Correlation IDs across job, execution and audit records.

## 6. Remediation architecture

All execution paths use a common adapter interface:

```go
type RemediationAdapter interface {
    Name() string
    Validate(ctx context.Context, request RemediationRequest) error
    Execute(ctx context.Context, request RemediationRequest) (ExecutionResult, error)
    Verify(ctx context.Context, request RemediationRequest) (VerificationResult, error)
}
```

The native adapter supports a small allowlisted action registry. The Ansible adapter invokes administrator-managed playbooks through a controlled process interface. Ansible is optional and must not be required for basic operation.

## 7. Frontend architecture

Use feature-oriented React modules:
- dashboard
- infrastructure
- discovery
- policies
- findings
- remediation
- approvals
- settings

Recommended libraries:
- React Router.
- TanStack Query.
- React Hook Form.
- Zod.
- Accessible component primitives.

Use server state through TanStack Query. Keep transient UI state local unless shared state is genuinely required.

## 8. Deployment

Initial services:
- `bricklayer-api`
- `bricklayer-worker`
- `bricklayer-web`
- `postgres`

The agent runs on managed hosts. Ansible is an optional runtime for the Ansible adapter.

Production deployment must use strong external secrets, TLS, persistent storage, backups and non-development credentials.

## 9. Observability

MVP:
- Structured logs.
- Request IDs and correlation IDs.
- Health and readiness endpoints.
- Basic internal metrics.
- OpenTelemetry-compatible instrumentation.

Do not require a separate monitoring stack to use Bricklayer.

## 10. Scaling triggers

Consider extracting services only when evidence shows:
- Worker throughput needs independent scaling.
- Agent ingestion has a distinct scaling profile.
- Policy evaluation creates database contention.
- Team ownership requires separate deployable boundaries.

Do not introduce distributed infrastructure pre-emptively.
