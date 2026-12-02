# Bricklayer Agent Protocol

## 1. Purpose

The Bricklayer agent is a lightweight Go binary installed on managed Linux servers. It collects inventory and configuration observations and communicates with the self-hosted control plane.

The agent is optional for discovery because SSH-based discovery is also supported.

## 2. Initial responsibilities

- Establish host identity.
- Collect operating system information.
- Collect CPU, memory, storage and network facts.
- Collect installed package information.
- Collect selected configuration observations.
- Send observations to the control plane.
- Send periodic heartbeat.
- Poll for authorised tasks.
- Submit task results.

The agent must not become a general-purpose remote shell.

## 3. Enrollment lifecycle

1. Administrator creates a short-lived, single-use enrollment token.
2. Token is provided to the agent at installation.
3. Agent sends token and host identity to enrollment endpoint over TLS.
4. Control plane validates token, expiry and organisation/environment scope.
5. Control plane creates agent identity and returns agent credentials.
6. Enrollment token is invalidated.
7. Agent stores credentials with restrictive local permissions.
8. Agent submits heartbeat and initial observation report.

Enrollment tokens must be stored hashed where feasible. Agent credentials must be revocable and rotatable.

## 4. Communication model

Use outbound HTTPS polling for the MVP. No inbound connection to the managed host is required for normal agent communication.

Suggested initial intervals are configurable:
- Heartbeat: 60 seconds.
- Task poll: 30 seconds.
- Inventory refresh: configurable, initially several hours.

These are starting defaults and should be tuned through pilot testing.

## 5. Protocol endpoints

- `POST /api/v1/agents/enroll`
- `POST /api/v1/agents/heartbeat`
- `POST /api/v1/agents/observations`
- `GET /api/v1/agents/tasks`
- `POST /api/v1/agents/tasks/{id}/result`

Agent requests use agent-specific authentication, not user session cookies.

## 6. Observation envelope

```json
{
  "resource_identity": {
    "machine_id": "machine-id",
    "hostname": "node-01"
  },
  "agent_version": "0.1.0",
  "observed_at": "2026-11-14T10:00:00Z",
  "observations": [
    {
      "type": "system",
      "key": "os",
      "value": {
        "name": "Ubuntu",
        "version": "24.04"
      }
    }
  ]
}
```

Every observation has:
- type
- key
- value
- observed timestamp
- source identity

The control plane must validate schema and payload size.

## 7. Task model

Tasks must be typed and allowlisted.

Example task types:
- `collect_inventory`
- `collect_ssh_config`
- `execute_approved_action`

A task envelope should include:
- task ID
- task type
- target agent/resource
- issue timestamp
- expiry
- parameters matching a registered schema
- plan/execution reference where relevant
- integrity/authentication metadata

Do not accept arbitrary shell strings as task definitions.

## 8. Agent security

- TLS certificate verification must remain enabled.
- Credentials must be unique per agent.
- Support revocation and rotation.
- Store credentials with restrictive permissions.
- Validate task target and expiry.
- Reject unknown task types.
- Avoid logging credentials or sensitive values.
- Run without root where possible.
- Elevate privileges only for explicitly defined operations.
- Bound task duration and output size.
- Do not execute a task twice when it is already completed.

## 9. Offline behaviour

- Maintain bounded local retry state.
- Use backoff for connection failures.
- Do not discard unsent observations immediately.
- Prevent unbounded disk growth.
- Report stale state to the control plane when connectivity returns.
- Expired tasks must not execute after reconnecting.

## 10. SSH parity

Agent and SSH discovery must normalise into the same observation schema. The source field distinguishes `agent` from `ssh`; policy evaluation should not depend on discovery method unless a policy explicitly requires it.

## 11. Initial collectors

- Host identity.
- OS distribution and version.
- Kernel version.
- CPU count/model where available.
- Memory.
- Filesystem capacity and usage.
- Network interfaces and addresses.
- Installed packages.
- SSH daemon configuration observations.
- Selected service states.

Collectors should be modular, testable and resilient to missing commands or permissions.
