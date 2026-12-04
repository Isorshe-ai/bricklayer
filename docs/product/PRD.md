# Product Requirements Document

## 1. Overview

Bricklayer is an open-source infrastructure operations intelligence platform for platform engineering and infrastructure teams managing cloud, on-premises and hybrid environments.

It provides a unified operational lifecycle:

**Discover → Observe → Compare → Identify → Plan → Approve → Execute → Verify → Audit**

Bricklayer should be independently useful when deployed on infrastructure controlled by the user. External tools are optional integrations, not prerequisites for core functionality.

## 2. Problem statement

Infrastructure teams use separate tools to provision, configure, monitor and secure infrastructure. Operational context becomes fragmented across inventory systems, configuration tools, security scanners, automation systems and manual records.

Teams need a practical way to understand:
- What infrastructure exists.
- What state it is currently in.
- Which configurations differ from expected state.
- Which conditions require attention.
- What corrective action is appropriate.
- Whether an approved action actually corrected the issue.

## 3. Target users

| Persona | Needs |
|---|---|
| Platform engineer | Infrastructure inventory, drift and controlled changes |
| DevOps engineer | Discover assets and safely remediate issues |
| Infrastructure administrator | Manage servers and configurations |
| Security engineer | Identify baseline violations and coordinate fixes |
| SRE | Correlate operational changes and verify outcomes |
| Team lead | Understand posture, approvals and operational accountability |

## 4. Product principles

1. Open-source core.
2. Self-hosted by default.
3. No mandatory SaaS dependency.
4. No per-node Bricklayer core licensing.
5. Optional integrations.
6. Approval-based production changes.
7. Auditable operations.
8. Secure-by-design execution.
9. Resource-conscious deployment.
10. Community-extensible architecture.

## 5. MVP scope

### In scope

- Organisation and environment management.
- User authentication and RBAC.
- Linux server onboarding through an agent and SSH.
- Inventory of operating system, CPU, memory, storage, network and packages.
- Time-stamped observations.
- Configuration baselines.
- Initial Linux security policies.
- Configuration drift detection.
- Findings and severity.
- Remediation plans.
- Approval and rejection workflow.
- Native allowlisted remediation actions.
- Ansible adapter.
- Post-execution verification.
- Audit history.
- Dashboard and inventory UI.

### Out of scope

- Terraform/OpenTofu replacement.
- Kubernetes distribution.
- SIEM/XDR replacement.
- Full monitoring platform.
- Full CI/CD platform.
- General-purpose configuration management replacement.
- Cloud billing/FinOps suite.
- Autonomous production remediation.
- Advanced AI remediation.

## 6. Initial platform support

Primary operating systems:
- Ubuntu Server 22.04 LTS.
- Ubuntu Server 24.04 LTS.
- Debian 12.

Rocky Linux and AlmaLinux are compatibility targets, but should not block the first release.

Initial resource types:
- Bare-metal Linux servers.
- Linux virtual machines.
- Proxmox-hosted VMs.
- GCP Compute Engine Linux VMs.
- Other cloud-hosted Linux VMs.
- On-premises Linux servers.

## 7. User journeys and acceptance criteria

### Journey A — Onboard a server

1. Administrator selects an environment.
2. Administrator chooses agent or SSH onboarding.
3. Bricklayer validates enrollment or SSH connectivity.
4. Discovery is queued and executed.
5. Resource and observations are registered.
6. UI shows discovery status and last-seen time.

Acceptance:
- Enrollment tokens are single-use and expire.
- SSH host keys are verified.
- Discovery failures show actionable errors.
- Repeated discovery updates the same resource when identity confidence is sufficient.
- Ambiguous duplicate identities are flagged for review.

### Journey B — Detect configuration drift

1. Administrator creates or selects a baseline.
2. Bricklayer collects observations.
3. Policy engine evaluates observed state.
4. Mismatch creates or updates a finding.
5. Finding links to resource, policy and evidence.

Acceptance:
- Findings include first and most recent detection times.
- Repeated evaluations update an existing active finding rather than creating unbounded duplicates.
- Resolved findings remain in history.

### Journey C — Remediate a finding

1. Operator creates a remediation plan.
2. Bricklayer validates action and parameters.
3. Approver reviews the plan.
4. Approver approves or rejects.
5. Approved plan is queued.
6. Adapter executes the action.
7. Bricklayer verifies the expected state.
8. Finding is resolved only when verification succeeds.

Acceptance:
- Production changes require approval by default.
- Approval is tied to an exact plan version.
- Material plan changes invalidate prior approval.
- A user cannot approve their own plan by default.
- Execution is idempotent.
- Execution success alone does not imply verification success.

### Journey D — Review infrastructure posture

Acceptance:
- Dashboard shows resource totals, environment distribution, findings, stale agents and pending approvals.
- Inventory is searchable and paginated.
- Findings can be filtered by severity and status.
- Users can navigate from a finding to resource and remediation history.

## 8. Functional requirements

| ID | Requirement | Priority |
|---|---|---|
| FR-001 | Organisation management | P0 |
| FR-002 | Environment management | P0 |
| FR-003 | User and role management, including organisation-scoped invitations | P0 |
| FR-004 | Agent enrollment tokens | P0 |
| FR-005 | SSH onboarding | P0 |
| FR-006 | Agent onboarding | P0 |
| FR-007 | Linux inventory collection | P0 |
| FR-008 | Observation storage | P0 |
| FR-009 | Baseline definition | P0 |
| FR-010 | Policy evaluation | P0 |
| FR-011 | Drift detection | P0 |
| FR-012 | Findings lifecycle | P0 |
| FR-013 | Remediation plans | P0 |
| FR-014 | Approval workflow | P0 |
| FR-015 | Native remediation | P0 |
| FR-016 | Verification | P0 |
| FR-017 | Audit trail | P0 |
| FR-018 | Dashboard and inventory UI | P0 |
| FR-019 | Ansible adapter | P1 |
| FR-020 | Inventory/finding export | P1 |
| FR-021 | OIDC | P1 |
| FR-022 | External integrations | P2 |

## 9. Non-functional requirements

### Security
- TLS for control-plane communication.
- Secure password hashing.
- Server-side RBAC.
- Organisation isolation.
- Encrypted secrets at rest.
- SSH host key verification.
- Agent credential revocation.
- Allowlisted remediation actions.
- Audit events for privileged operations.

### Reliability
- Jobs survive application restarts.
- Retry policy is explicit.
- Discovery and execution are idempotent where possible.
- Stale resources are distinguished from healthy resources.
- Migrations are versioned.
- Backup and restore are documented.

### Performance
- Agent steady-state memory target below 50 MB under ordinary conditions; validate through benchmarks.
- Discovery work is bounded.
- Large reports are processed asynchronously.
- API collections are paginated.

### Connectivity
- Agents use outbound HTTPS polling initially.
- Temporary control-plane unavailability must not corrupt agent state.
- Results are retryable.
- Offline/stale state is visible.

## 10. MVP success measures

Measure during pilot deployments:
- Time to onboard a supported server.
- Inventory field coverage.
- Discovery freshness.
- Drift detection latency.
- Verified remediation success rate.
- Invalid or unapproved executions blocked.
- Agent CPU, memory and bandwidth.
- Deployment success without paid external services.
- External contributions and deployments.

Targets should be established from pilot data rather than asserted as proven performance.
