# Bricklayer Security Model

## 1. Security objectives

Bricklayer can inspect and modify infrastructure. A compromise of the control plane, agent identity, SSH credentials or execution workflow could affect production systems.

Security must therefore be treated as a core product capability.

## 2. Trust boundaries

1. Browser and user session.
2. API/control plane.
3. PostgreSQL and secret storage.
4. Background worker and execution adapters.
5. Agent-managed hosts.
6. SSH-managed hosts.
7. Optional external integrations.

Authentication in one zone does not imply unrestricted authorisation in another.

## 3. Identity and access

- Secure password hashing.
- HttpOnly, Secure browser cookies.
- Appropriate SameSite policy.
- CSRF protection for cookie-authenticated state-changing requests.
- Server-side RBAC.
- Organisation isolation.
- Revocable API and agent credentials.
- OIDC readiness.
- Rate limiting on authentication and enrollment.

Suggested roles:
- Owner.
- Administrator.
- Operator.
- Approver.
- Viewer.

## 4. Secrets

- Encrypt secrets at rest.
- Keep encryption keys outside the database.
- Support key rotation.
- Avoid secrets in logs, errors, observations and audit metadata.
- Prefer references to external secret stores when available.
- Never store private keys or passwords in ordinary resource JSON.

## 5. Agent security

- Unique identity per agent.
- Single-use, expiring enrollment token.
- TLS verification.
- Credential rotation and revocation.
- Task allowlist.
- Task target validation.
- Task expiry.
- Bounded output and execution time.
- Least privilege.
- No general-purpose remote shell.

## 6. SSH security

- Verify host keys.
- Do not disable host key checking in production.
- Use dedicated least-privilege accounts.
- Separate discovery credentials from remediation privileges where practical.
- Encrypt private key material or use secure secret references.
- Restrict SSH access and record its use.

## 7. Remediation security

- No arbitrary shell execution endpoint.
- Typed action registry.
- Strict parameter validation.
- Approval required for production by default.
- Approval tied to exact plan version.
- Self-approval blocked by default.
- Revalidate immediately before execution.
- Enforce idempotency and concurrency control.
- Record execution and verification.
- Bound time and output.

## 8. Audit

Record:
- Actor type and ID.
- Action.
- Target.
- Timestamp.
- Correlation ID.
- Relevant non-secret metadata.
- Approval decision.
- Execution status.
- Verification result.

Application APIs must not provide ordinary users with audit update/delete operations. This is application-level append-only behaviour, not a claim of cryptographic immutability. Tamper-evident chaining may be considered later.

## 9. Tenant isolation

Every tenant-owned query must be scoped to an authorised organisation. Validate ownership across related records, not only the top-level resource ID.

Test:
- Cross-organisation resource access.
- Cross-organisation finding access.
- Cross-organisation execution access.
- Agent attempting to submit data for another resource.
- User changing organisation IDs in request payloads.

PostgreSQL row-level security may provide defence in depth but does not replace application authorisation.

## 10. Supply chain and deployment

- Pin or constrain dependencies.
- Scan dependencies and container images.
- Use minimal container images.
- Run non-root where possible.
- Use read-only filesystems where practical.
- Keep production secrets out of Compose files and source control.
- Document backup and restore.
- Publish vulnerability disclosure instructions.
- Maintain a supported upgrade path.
