# Architecture Decision Records

This document records current architectural decisions. Revisit them only when requirements or measured evidence justify a change.

## ADR-001: Open-source, self-hosted core

**Status:** Locked

**Decision:** Core discovery, inventory, drift detection, policy evaluation, approvals, native remediation and audit remain open source and self-hostable. No Bricklayer core subscription or per-node licence is required.

**Rationale:** Accessibility, user control, community adoption and avoidance of mandatory SaaS.

## ADR-002: Modular monolith

**Status:** Accepted

**Decision:** Build the initial control plane as a Go modular monolith.

**Rationale:** Simpler deployment, development and operations. Module boundaries preserve future extraction options.

## ADR-003: Go backend and agent

**Status:** Selected

**Decision:** Use Go for API, worker and Linux agent.

**Rationale:** Shared language, static binaries, concurrency and modest runtime footprint.

## ADR-004: React frontend

**Status:** Locked

**Decision:** React + TypeScript + Tailwind CSS + Vite.

**Rationale:** User-selected frontend direction and a straightforward SPA deployment model.

## ADR-005: PostgreSQL as system of record

**Status:** Accepted

**Decision:** Use PostgreSQL for tenant data, resources, observations, findings, jobs, approvals, executions and audit events.

**Rationale:** Strong relational integrity, JSONB flexibility and mature operational tooling.

## ADR-006: Both agent and SSH discovery

**Status:** Locked

**Decision:** Support agent-based and SSH-based onboarding in the MVP.

**Rationale:** Supports different operational constraints. Both paths must normalise into the same resource and observation model.

## ADR-007: Native and Ansible remediation

**Status:** Locked

**Decision:** Implement a native allowlisted remediation engine and an optional Ansible adapter behind a shared interface.

**Rationale:** Native functionality preserves independence; Ansible provides an established automation path for users who already operate it.

## ADR-008: Approval-based production autonomy

**Status:** Locked

**Decision:** Production remediation requires explicit approval by default. Approval binds to an exact plan version.

**Rationale:** Reduce risk from automated infrastructure changes and provide accountability.

## ADR-009: PostgreSQL-backed jobs initially

**Status:** Accepted

**Decision:** Use a durable PostgreSQL job queue in the MVP.

**Rationale:** Avoid an additional broker before scale requirements are demonstrated.

## ADR-010: Docker Compose first

**Status:** Accepted

**Decision:** Docker Compose is the initial supported deployment path. Helm is deferred.

**Rationale:** Lower barrier to self-hosting and early adoption.

## ADR-011: Apache-2.0 licence

**Status:** Proposed; owner confirmation required

**Decision:** Recommend Apache License 2.0, subject to explicit confirmation and dependency licence audit.

**Rationale:** Permissive use and redistribution terms with an express patent grant.
