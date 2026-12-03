# Bricklayer Data Model

## 1. Design principles

- PostgreSQL is the system of record.
- UUID primary keys.
- UTC timestamps.
- Tenant ownership is explicit.
- Foreign keys enforce relationships.
- JSONB is used for flexible observations and adapter metadata, not as a substitute for core relational modelling.
- Secrets must never be stored in ordinary observation payloads.
- Audit and execution history are retained.
- Policies and remediation plans are versioned.

## 2. Core entities

| Entity | Purpose |
|---|---|
| organisations | Tenant boundary |
| users | User accounts |
| organisation_memberships | User role within organisation |
| environments | Development, staging, production, custom |
| agents | Agent identity, version and last-seen status |
| resources | Servers and other discovered assets |
| resource_relationships | Dependencies and relationships |
| integrations | Optional external integrations |
| credentials | Encrypted credential material or secret references |
| observations | Time-stamped collected facts |
| baselines | Expected configuration state |
| policies | Policy metadata |
| policy_versions | Immutable policy definitions |
| findings | Detected issues |
| remediation_plans | Proposed corrective actions |
| approvals | Decisions tied to plan version |
| executions | Adapter execution records |
| verifications | Post-execution checks |
| jobs | Durable background work |
| audit_events | Operational history |

## 3. Relationship summary

```mermaid
erDiagram
  ORGANISATIONS ||--o{ ENVIRONMENTS : contains
  ORGANISATIONS ||--o{ ORGANISATION_MEMBERSHIPS : has
  USERS ||--o{ ORGANISATION_MEMBERSHIPS : joins
  ENVIRONMENTS ||--o{ RESOURCES : groups
  RESOURCES ||--o{ OBSERVATIONS : produces
  RESOURCES ||--o{ FINDINGS : affected_by
  RESOURCES ||--o{ RESOURCE_RELATIONSHIPS : relates
  POLICIES ||--o{ POLICY_VERSIONS : versions
  POLICY_VERSIONS ||--o{ FINDINGS : generates
  FINDINGS ||--o{ REMEDIATION_PLANS : addressed_by
  REMEDIATION_PLANS ||--o{ APPROVALS : reviewed_by
  REMEDIATION_PLANS ||--o{ EXECUTIONS : executed_as
  EXECUTIONS ||--o{ VERIFICATIONS : verified_by
  ORGANISATIONS ||--o{ AUDIT_EVENTS : records
  ORGANISATIONS ||--o{ JOBS : schedules
```

## 4. Important fields and constraints

### Resource identity
A resource should record:
- organisation ID
- environment ID
- resource type
- display name and hostname
- primary IP
- machine ID
- provider and provider resource ID where known
- discovery method
- operational status
- metadata
- last discovery timestamp

Identity resolution should prefer stable identifiers. Hostname and IP alone are not reliable permanent keys.

### Observation
An observation should record:
- organisation ID
- resource ID
- observation type
- observation key
- JSONB value
- source (`agent`, `ssh`, or future integration)
- observed timestamp
- ingestion timestamp

### SSH target and credentials
SSH targets may persist host metadata and the verified public host key. Passwords, private keys, and passphrases are submitted for one discovery request only and must not be stored in target, job, observation, or audit data. The nullable credential reference remains available for future secret-provider integrations.

### Finding
A finding should record:
- organisation and resource
- policy version
- title and description
- severity
- status
- first and last detection timestamps
- resolution timestamp
- evidence metadata

Use a stable deduplication identity, such as resource + policy version/rule + finding key, so at most one unresolved finding exists per resource/rule. Resolved and false-positive records remain as lifecycle history.

### Remediation plan
A plan should record:
- finding and target resource
- adapter
- action type
- plan version
- validated parameters
- expected outcome
- rollback definition where possible
- status
- creator
- expiry

### Approval
Approval must reference:
- exact remediation plan
- exact plan version
- approver
- decision
- comment
- decision timestamp

### Execution
Execution should record:
- organisation
- plan
- adapter
- status
- unique idempotency key
- start/completion timestamps
- exit code
- bounded output summary
- error summary
- adapter metadata

### Audit event
Audit records should include:
- actor type and ID
- action
- target type and ID
- correlation ID
- metadata
- timestamp

## 5. Database implementation checklist

- [ ] Create migrations for core entities.
- [ ] Add organisation-scoped indexes.
- [ ] Add foreign keys and status constraints.
- [ ] Add indexes for resource observation queries.
- [ ] Add unique constraints for membership and idempotency.
- [ ] Add enrollment token storage with expiry and single-use enforcement.
- [ ] Add secure credential storage/reference model.
- [ ] Add user session and API token storage.
- [ ] Add policy targeting model.
- [ ] Add finding deduplication strategy.
- [ ] Define observation retention.
- [ ] Define audit retention and backup.
- [ ] Test cross-tenant access prevention.

## 6. Schema evolution

Every schema change must be a versioned migration. Prefer additive migrations first. Destructive changes require a documented migration and rollback/recovery plan. Application code must not assume a migration has succeeded without checking readiness.
