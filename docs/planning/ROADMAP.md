# Bricklayer MVP Roadmap and Engineering Backlog

## 1. Delivery principle

Build demonstrable vertical slices. Do not implement every module in isolation and defer integration until the end.

The first complete slice is:

**One Linux server → one observation → one policy → one finding → one approved remediation → one verification → one audit trail.**

## 2. Milestones

### M0 — Foundation
- [ ] Create monorepo.
- [ ] Add README, contribution and security policies.
- [ ] Set up Go workspace.
- [ ] Set up React/Vite/TypeScript/Tailwind.
- [ ] Add PostgreSQL Compose service.
- [ ] Add API and worker skeletons.
- [ ] Add migration tooling.
- [ ] Add OpenAPI file.
- [ ] Add lint/format/test commands.
- [ ] Configure CI.

Exit: a contributor can clone, configure and run the skeleton.

### M1 — Identity and organisation
- [ ] User model and authentication.
- [ ] Secure browser sessions.
- [ ] Organisation and membership.
- [x] RBAC.
- [ ] Environment CRUD.
- [x] Login and environment UI.
- [x] Organisation member and role management with one-time invitation tokens.
- [ ] Tenant isolation tests.

Exit: users can securely manage an organisation and its environments.

### M2 — Discovery
- [ ] Resource registry.
- [x] Enrollment token lifecycle.
- [x] Agent identity and heartbeat.
- [x] Basic Go agent system collector.
- [x] Observation ingestion.
- [x] One-time SSH credential submission without persistence.
- [x] SSH host key verification.
- [x] Fixed, read-only SSH discovery with bounded output and timeouts.
- [x] Normalised observation model.
- [ ] Duplicate identity review.
- [x] Onboarding UI.

Exit: both onboarding methods discover supported Linux servers.

### M3 — Inventory
- [x] Resource list/detail APIs.
- [x] Observation queries.
- [ ] Resource relationships.
- [x] Dashboard summary.
- [x] Inventory UI.
- [x] Resource detail tabs.
- [x] Search, filtering and pagination.
- [x] Stale discovery indicators.

Exit: operators can inspect infrastructure state across environments.

### M4 — Baselines and drift
- [x] Policy schema.
- [x] Baseline schema.
- [x] Policy versioning.
- [x] Evaluation engine for stored `equals` rules.
- [x] Environment-scoped and global baseline comparison.
- [x] Drift detection.
- [x] Finding lifecycle and deduplication.
- [x] Initial Linux policies.
- [x] Findings UI and integration tests.

Exit: an intentional configuration change generates a finding with evidence.

### M5 — Native remediation
- [ ] Adapter interface.
- [ ] Action registry.
- [ ] Plan validation.
- [x] Approval workflow.
- [x] Approval expiry and version binding.
- [x] Execution queue and per-resource serialization.
- [x] First native action.
- [x] Post-action verification.
- [x] Audit lifecycle.
- [x] Approval/execution UI.
- [x] Safety tests.

Exit: a finding can be corrected through an approved and verified native action.

### M6 — Ansible adapter
- [x] Runtime detection.
- [x] Controlled playbook registry.
- [x] Target mapping validation.
- [x] Process invocation.
- [x] Output capture and timeout.
- [x] Verification integration.
- [x] Failure handling.
- [x] Documentation and tests.

Exit: Ansible can execute approved plans through the same orchestration lifecycle. Execution is synchronous in the API request; crash recovery and independent verification remain follow-up hardening.

### M7 — Public MVP hardening
- [ ] Security review.
- [ ] Tenant isolation review.
- [ ] Credential encryption review.
- [ ] Agent and SSH review.
- [ ] Execution boundary review.
- [ ] Backup/restore guide.
- [ ] Production Compose deployment.
- [ ] Installation and upgrade guide.
- [ ] OS compatibility matrix.
- [ ] Vulnerability scanning in CI.
- [ ] Release automation.
- [ ] First public release.

Exit: a new user can deploy and use the full MVP without a Bricklayer subscription or mandatory external service.

## 3. First vertical-slice test

1. Deploy Bricklayer.
2. Create production environment.
3. Onboard Ubuntu server.
4. Collect SSH configuration.
5. Evaluate policy requiring password authentication disabled.
6. Deliberately enable password authentication.
7. Trigger discovery/evaluation.
8. Confirm finding appears.
9. Create native remediation plan.
10. Approve plan with a separate approver.
11. Execute action.
12. Re-collect effective configuration.
13. Verify expected state.
14. Resolve finding.
15. Inspect full audit timeline.

## 4. Definition of done for each feature

A feature is not done until:
- Domain logic is implemented.
- API contract is documented.
- Authorisation is enforced.
- Database migration is included where needed.
- Unit and integration tests exist.
- UI is connected where applicable.
- Errors and edge cases are handled.
- Logs do not expose secrets.
- Documentation is updated.

## 5. Pilot metrics

Capture actual measurements:
- Server onboarding time.
- Discovery coverage and freshness.
- Drift detection latency.
- Remediation verification success.
- Job retry and failure rates.
- Agent CPU/memory/bandwidth.
- Deployment resource requirements.
- User feedback and onboarding friction.

## 6. Deferred capabilities

- Kubernetes resource discovery and operations.
- Cloud resource discovery beyond initial VM inventory.
- Wazuh, NetBox, Rudder and CloudQuery integrations.
- Advanced dependency graph.
- Event correlation across tools.
- AI-assisted remediation planning.
- Autonomous remediation policies.
- Helm deployment.
- Enterprise SSO and advanced compliance reporting.

These should be prioritised only after validating MVP usage and demand.
