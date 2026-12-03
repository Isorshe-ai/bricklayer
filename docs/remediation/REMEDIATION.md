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

The native adapter queues a typed task to a recently active enrolled agent and supports only `ssh.disable_password_authentication`. The optional Ansible adapter runs administrator-registered remediation and verification playbooks from the control plane.

## 4. Native action registry

Initial candidate actions:
- `ssh.disable_password_authentication` (implemented with configuration limits below)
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

The current SSH action requires a Linux agent running as root. It edits `/etc/ssh/sshd_config` directly when there is no include, or adds `/etc/ssh/sshd_config.d/00-bricklayer.conf` for the standard `/etc/ssh/sshd_config.d/*.conf` include. It refuses unsupported include patterns, `Match` directives, nested includes, and unsafe drop-ins. Existing files are backed up to a `.bricklayer.bak` sibling; a newly created drop-in is removed if validation fails. It runs `sshd -t`, reloads `sshd` or `ssh`, and checks `sshd -T`. If validation or reload fails, it restores the prior file state and reports failure.

## 5. Ansible adapter

Ansible is optional. Basic Bricklayer functionality must work without Ansible installed.

Required behaviour before Ansible execution is enabled:
- Detect and validate the `ansible-playbook` runtime when an adapter is registered and again before execution.
- Restrict registration to owners/administrators and playbooks inside the configured, read-only registry (`BRICKLAYER_ANSIBLE_PLAYBOOK_ROOT`).
- Require separate remediation and verification playbooks. Plans snapshot both file digests and the runtime path; execution rejects changes made after approval.
- Resolve the target from the resource's primary IP or hostname and accept only IPv4 addresses or DNS hostnames.
- Invoke the runtime with structured arguments, host-key checking enabled, a sanitized environment, bounded output capture and a configurable timeout (up to one hour).
- Run the verifier only after remediation succeeds. The verifier receives `bricklayer_expected_outcome` as an Ansible extra variable and must independently assert the expected state.
- Record execution and verification status, output size/digest, target, adapter and playbook digests. Raw Ansible output is not persisted.

Do not accept unrestricted user-supplied playbook text through the execution API.

Ansible execution currently runs synchronously in the API request. A process or control-plane interruption can leave an execution marked `running` until its lock expires; operators should inspect such executions before retrying. Verification success is based on the administrator-managed verifier's exit status; the control plane does not independently inspect the target, and `observed_state` is empty for Ansible verification records.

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

Verification must independently inspect the expected state. The current agent runs `sshd -T` after the config test and service reload and reports the observed `PasswordAuthentication` setting. The control plane resolves a finding only if that authenticated result reports the expected value. This is agent-reported evidence, not an independent second connection to the host.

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
