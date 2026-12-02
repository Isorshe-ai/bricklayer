# Remediation and Approval Specification

## 1. Purpose

Bricklayer coordinates safe, auditable remediation across managed infrastructure. The orchestrator provides a consistent lifecycle regardless of whether an action is executed by the native adapter or Ansible.

## 2. Lifecycle

```mermaid
stateDiagram-v2
  [*] --> Proposed
  Proposed --> AwaitingApproval
  AwaitingApproval --> Rejected
  AwaitingApproval --> Approved
  Approved --> Queued
  Queued --> Running
  Running --> VerificationPending
  Running --> Failed
  VerificationPending --> Verified
  VerificationPending --> VerificationFailed
  Failed --> Proposed: New plan required
  VerificationFailed --> Proposed: New plan required
  Verified --> [*]
  Rejected --> [*]
```

## 3. Shared adapter interface

```go
type RemediationAdapter interface {
    Name() string
    Validate(ctx context.Context, request RemediationRequest) error
    Execute(ctx context.Context, request RemediationRequest) (ExecutionResult, error)
    Verify(ctx context.Context, request RemediationRequest) (VerificationResult, error)
}
```

Adapters:
- `native`
- `ansible`

The orchestrator owns plan validation, approval, queueing, execution state, audit and verification state transitions.

## 4. Native action registry

Initial candidate actions:
- `ssh.disable_password_authentication`
- `package.ensure_version`
- `service.ensure_state`
- `file.ensure_permissions`

Each action defines:
- Parameter schema.
- Supported operating systems.
- Required privileges.
- Preconditions.
- Execution procedure.
- Expected outcome.
- Verification procedure.
- Timeout.
- Rollback or recovery behaviour where possible.

No generic arbitrary command action should be exposed.

## 5. Ansible adapter

Ansible is optional. Basic Bricklayer functionality must work without Ansible installed.

MVP behaviour:
- Detect Ansible runtime.
- Use administrator-managed playbooks.
- Resolve playbook from a controlled registry/path.
- Validate target inventory mapping.
- Invoke process with structured arguments, not shell string concatenation.
- Capture bounded stdout/stderr and exit status.
- Enforce timeout.
- Run explicit verification.
- Record runtime and playbook metadata.

Do not accept unrestricted user-supplied playbook text through the execution API.

## 6. Approval policy

Defaults:
- Production remediation requires approval.
- Plan approval is tied to an exact plan version.
- Any material plan change invalidates approval.
- Approval expires after a configured period.
- Creator cannot approve own plan by default.
- Rejected plans cannot execute.
- Execution revalidates the plan and resource state.

## 7. Execution safety

- Validate adapter and action type.
- Validate all parameters.
- Check user permission.
- Check resource status and reachability.
- Check approval and expiry.
- Check plan version.
- Use idempotency key.
- Prevent conflicting concurrent execution on one resource.
- Enforce timeouts.
- Bound output size.
- Record actor and correlation ID.
- Verify after execution.

## 8. Verification

Execution success is not equivalent to successful remediation.

Verification must independently inspect the expected state. For example, after changing SSH configuration, Bricklayer should re-collect the effective configuration or parse the relevant configuration with appropriate handling of included files and overrides.

Possible statuses:
- `pending`
- `passed`
- `failed`
- `inconclusive`

A finding is resolved only when its underlying condition is no longer present and the verification/policy evaluation confirms this.

## 9. Failure handling

Failures should record:
- Adapter.
- Execution ID.
- Target resource.
- Error category.
- Bounded diagnostic output.
- Whether partial changes may have occurred.
- Whether recovery is recommended.

A retry must not blindly repeat a non-idempotent action. Failed or inconclusive operations may require a new plan and renewed approval.

## 10. Required tests

- Unapproved plan is blocked.
- Expired approval is blocked.
- Modified plan is blocked until re-approved.
- Duplicate idempotency key does not duplicate execution.
- Unknown action type is rejected.
- Invalid action parameters are rejected.
- Timeout is recorded.
- Partial failure is recorded.
- Execution success with verification failure does not resolve finding.
- Successful verification resolves the finding.
