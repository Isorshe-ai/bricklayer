# Bricklayer
## Product Description, Architecture & Product Roadmap

**Product:** Bricklayer<br>
**Tagline:** Discover. Understand. Secure. Remediate.<br>
**Category:** Infrastructure Operations Intelligence Platform<br>
**Product Stage:** MVP<br>
**Deployment Model:** Self-hosted, open-source<br>
**Initial Audience:** Platform Engineering, DevOps, Infrastructure and SRE teams<br>
**Target Environments:** Hybrid infrastructure — on-premises, private cloud and public cloud

---

# 1. Executive Summary

Bricklayer is an open-source infrastructure operations intelligence platform designed to help organisations discover, understand, secure and manage their infrastructure from a unified operational control plane.

Modern infrastructure environments are distributed across physical servers, virtual machines, cloud platforms, containers and Kubernetes clusters. Teams often rely on several disconnected tools to monitor infrastructure, manage configurations, detect security issues, provision resources and execute operational changes.

Although these tools solve individual problems, infrastructure teams frequently lack a unified understanding of:

- What infrastructure resources exist.
- Who owns and manages those resources.
- How resources relate to one another.
- What has changed across the environment.
- Whether infrastructure configurations comply with approved baselines.
- Which security and operational risks require attention.
- What action should be taken to resolve identified issues.
- Whether a remediation was successfully executed and verified.

Bricklayer addresses this operational gap by providing a common layer for infrastructure discovery, inventory, configuration intelligence, security posture assessment, change tracking and controlled remediation.

The platform is designed to integrate with existing infrastructure tools rather than replace them.

Its central purpose is to transform infrastructure data into actionable operational intelligence and provide a safe, auditable process for resolving identified issues.

Bricklayer will be:

- **Open-source:** Core functionality remains available without licensing fees.
- **Self-hosted:** Organisations retain control of their deployments and data.
- **Hybrid-ready:** Supports infrastructure distributed across different environments.
- **Integration-friendly:** Connects to existing infrastructure and automation tools.
- **Approval-based:** Production changes require explicit authorisation by default.
- **Extensible:** Designed to support additional integrations, policies and remediation capabilities over time.

## 1.1 Product Vision

To become an accessible, open-source operational intelligence and remediation platform for managing infrastructure across hybrid environments.

## 1.2 Product Mission

To give infrastructure teams a unified understanding of their environments and a safe, consistent way to detect, investigate and resolve infrastructure issues.

## 1.3 Product Positioning

Bricklayer is an infrastructure operations intelligence platform that connects infrastructure resources, configuration state, operational changes, security findings and remediation workflows.

It sits above existing infrastructure tools as an intelligence and coordination layer.

It is not intended to replace configuration management systems, monitoring platforms, vulnerability scanners, cloud management tools or infrastructure provisioning tools.

Instead, Bricklayer connects information from these systems and provides a consistent workflow for acting on it.

## 1.4 Core Value Proposition

**Know what you have. Understand what changed. Identify what is wrong. Decide what to do. Remediate safely. Verify the outcome.**

---

# 2. Problem Statement

Infrastructure management has become increasingly complex.

Organisations commonly operate a mixture of:

- Bare-metal servers.
- Virtual machines.
- Proxmox and other virtualisation platforms.
- AWS, Azure and Google Cloud resources.
- Docker environments.
- Kubernetes clusters.
- Databases and application services.
- Network infrastructure.
- On-premises and remote infrastructure.

These resources are frequently managed using different tools, dashboards, automation scripts and administrative processes.

This creates several operational challenges.

## 2.1 Infrastructure Visibility Gaps

Teams may not have a reliable, continuously updated inventory of infrastructure resources.

New servers can be deployed without being properly documented. Existing servers can be abandoned, duplicated or forgotten.

## 2.2 Configuration Drift

Infrastructure configurations change over time.

A server that was initially configured according to an approved standard may gradually diverge because of:

- Manual administrative changes.
- Emergency fixes.
- Untracked software installations.
- Changes to firewall rules.
- Package updates.
- Configuration management inconsistencies.
- Incomplete deployment automation.

These changes can introduce security vulnerabilities, reliability issues and compliance problems.

## 2.3 Fragmented Operational Intelligence

Security scanners, monitoring tools, inventory systems and automation platforms often maintain separate views of the same infrastructure.

An infrastructure team may know that a vulnerability exists but lack sufficient context to understand:

- Which environment is affected.
- Who owns the affected resource.
- Whether the resource supports a critical application.
- What other infrastructure depends on it.
- Whether the vulnerability has already been addressed.
- What remediation action is appropriate.

## 2.4 Unsafe or Unstructured Remediation

Remediation is often performed manually or through disconnected scripts.

This creates risks around:

- Unauthorised changes.
- Inconsistent execution.
- Lack of approval records.
- Poor change traceability.
- Incomplete verification.
- Unclear accountability.

## 2.5 Operational Knowledge Silos

Infrastructure knowledge is frequently distributed across engineers, documentation, scripts and disconnected platforms.

When engineers leave or teams change, operational knowledge can be lost.

Bricklayer aims to provide a common operational record that makes infrastructure state and changes easier to understand.

---

# 3. Product Principles

Bricklayer's development should be guided by the following principles.

## 3.1 Open-Source First

The core platform should remain open-source.

There should be no mandatory proprietary service, paid licence or per-node fee required to operate the core platform.

The project should favour transparent architecture, documented APIs and community-maintainable integrations.

## 3.2 Self-Hosted by Design

The platform should be deployable within an organisation's own infrastructure.

Users should retain control over:

- Infrastructure inventory.
- Credentials.
- Operational observations.
- Security findings.
- Policies.
- Remediation records.
- Audit history.

## 3.3 Hybrid Infrastructure Support

Bricklayer should not assume that infrastructure exists exclusively within a single cloud provider.

The architecture should support physical infrastructure, virtualisation platforms, private cloud and public cloud environments.

## 3.4 Integrate, Do Not Replace

Bricklayer should leverage established tools where they already provide mature capabilities.

Examples include:

- Ansible for configuration management and automation.
- Wazuh for security monitoring and threat detection.
- NetBox for network and infrastructure documentation.
- CloudQuery for cloud asset discovery.
- Kubernetes APIs for cluster and workload information.
- Prometheus and OpenTelemetry ecosystems for observability.

These integrations should enrich Bricklayer rather than become mandatory dependencies.

## 3.5 Safe Automation

Automation must be predictable, controlled and auditable.

Production remediation should require approval by default.

## 3.6 Evidence-Based Intelligence

Bricklayer should distinguish between observed facts, inferred relationships, policy violations and proposed actions.

It should not present assumptions as confirmed infrastructure state.

## 3.7 Lightweight Operation

The MVP should run on modest infrastructure and avoid unnecessary architectural complexity.

The first release should favour a modular monolith over distributed microservices.

---

# 4. Target Users

## 4.1 Platform Engineers

Need a consolidated view of infrastructure resources, configuration state, operational changes and remediation activities.

## 4.2 DevOps Engineers

Need to identify configuration drift, investigate deployment-related changes and maintain consistency across environments.

## 4.3 Infrastructure and Systems Administrators

Need to discover servers, understand their configurations, identify operational issues and perform controlled maintenance.

## 4.4 Site Reliability Engineers

Need operational context, infrastructure relationships, change history and evidence to support incident investigation and reliability improvements.

## 4.5 Security Engineers

Need infrastructure visibility, security posture assessments, policy findings and controlled remediation workflows.

## 4.6 Small and Medium-Sized Organisations

Need infrastructure management capabilities without expensive enterprise licensing or complex platform requirements.

---

# 5. Product Scope and Capability Model

Bricklayer is organised around six primary capability areas.

1. Infrastructure discovery.
2. Unified inventory and resource relationships.
3. Configuration intelligence and drift detection.
4. Security posture and policy assessment.
5. Operational change intelligence.
6. Controlled remediation and verification.

These capabilities should share a common resource model and operational data layer.

---

# 6. MVP Product Features

The MVP should establish a useful operational foundation rather than attempt to implement every long-term feature.

## 6.1 User Authentication and Organisation Management

Bricklayer should support authenticated access and organisation-level data separation.

Initial functionality:

- User registration and login.
- Organisation creation.
- Organisation membership.
- Basic role-based access control.
- Organisation-scoped resources.
- Session management.
- Password management.
- Audit records for important administrative actions.

Proposed initial roles:

| Role | Responsibilities |
|---|---|
| Owner | Full organisation control |
| Administrator | Manage users, environments and platform configuration |
| Operator | Manage discovery and remediation workflows |
| Viewer | Read-only access to resources, findings and reports |

Future functionality:

- OIDC authentication.
- SSO.
- LDAP integration.
- Fine-grained permissions.
- Team and project-level access.
- Multi-factor authentication.
- External identity provider integration.

## 6.2 Environment Management

Users should be able to organise infrastructure into logical environments.

Examples:

- Production.
- Staging.
- Development.
- Testing.
- Disaster recovery.
- Data centre.
- Private cloud.
- Public cloud.

Each environment should have:

- Name.
- Description.
- Environment type.
- Organisation ownership.
- Tags.
- Resource associations.
- Creation and modification timestamps.

Future functionality:

- Hierarchical environments.
- Business unit ownership.
- Cost centres.
- Environment-specific policies.
- Environment-specific approval requirements.

## 6.3 Infrastructure Discovery

Discovery is one of Bricklayer's most important capabilities.

The MVP should support two discovery methods.

### A. Agent-Based Discovery

Bricklayer will provide a lightweight Linux agent written in Go.

The agent runs on managed servers and periodically collects infrastructure observations.

Initial collected information:

**System identity**
- Hostname.
- Machine ID.
- Operating system.
- Distribution.
- OS version.
- Kernel version.
- Architecture.
- Boot time.

**Hardware and resource information**
- CPU model and core count.
- Memory capacity and usage information.
- Filesystem capacity and utilisation.
- Disk information.
- Network interfaces.
- IP addresses.

**Software information**
- Installed packages.
- Package versions.
- Package manager.
- Running services.
- Selected system processes.

**Security-related observations**
- SSH configuration.
- Firewall status.
- Open listening ports.
- Privileged accounts.
- Selected security settings.

The agent should collect only information explicitly permitted by the configured discovery profile.

### Agent Communication

The agent should initiate outbound HTTPS communication to the Bricklayer control plane.

It should not require the control plane to initiate inbound connections to managed servers.

Proposed workflow:

1. An administrator creates an agent enrollment token.
2. The administrator installs the agent on a Linux server.
3. The agent uses the enrollment token to register.
4. Bricklayer validates and consumes the one-time token.
5. The agent receives a unique identity and credential.
6. The agent begins sending observations.
7. The control plane normalises and stores the observations.
8. The resource inventory is created or updated.

Security requirements:

- Single-use enrollment tokens.
- Short token expiration.
- Unique agent identity.
- Revocable agent credentials.
- TLS communication.
- No secrets in observation payloads.
- Secure credential storage.
- Agent version reporting.
- Bounded observation payloads.

### B. SSH-Based Discovery

SSH discovery allows administrators to discover infrastructure without installing an agent.

The user supplies or references SSH credentials and selects target hosts. The initial implementation accepts a one-time password or private key for each discovery request and does not persist credential material.

Initial functionality:

- Register SSH targets.
- Accept one-time SSH credentials without persisting secret material.
- Verify host keys using known_hosts.
- Connect using SSH.
- Execute fixed, read-only discovery commands.
- Collect system information.
- Normalise results into the common resource model.
- Record discovery status and timestamps.

SSH discovery should not expose an arbitrary command execution interface.

The MVP should use a predefined list of discovery operations.

Security requirements:

- SSH host-key verification.
- Read-only discovery by default.
- Secure credential handling.
- Connection timeouts.
- Command timeouts.
- Bounded output.
- No credential logging.
- Audit records for discovery operations.

### Common Discovery Model

Agent and SSH discovery must feed into the same resource and observation model.

The platform should not maintain separate inventories for agent-managed and SSH-discovered systems.

A resource should have:

- Stable internal identifier.
- Organisation.
- Environment.
- Resource type.
- Hostname or display name.
- Operating system.
- Discovery source.
- External identifiers where available.
- Last-seen timestamp.
- Status.
- Tags.
- Metadata.

Resource identity should prioritise stable machine identifiers over mutable properties such as IP addresses and hostnames.

## 6.4 Unified Infrastructure Inventory

The inventory provides a central view of discovered resources.

MVP resource categories:

- Linux servers.
- Virtual machines.
- Physical servers where discoverable.
- Basic network interfaces.
- Discovered services.
- Installed software packages.

Initial dashboard information:

- Total resources.
- Online and recently seen resources.
- Resources by environment.
- Resources by operating system.
- Resources by discovery method.
- Recently discovered resources.
- Resources with active findings.

Resource detail pages should provide:

- System information.
- Hardware information.
- Network information.
- Installed packages.
- Running services.
- Discovery history.
- Observations.
- Associated findings.
- Remediation history.

Future resource categories:

- Windows servers.
- Cloud instances.
- Storage resources.
- Databases.
- Kubernetes clusters.
- Kubernetes nodes and workloads.
- Containers.
- Network devices.
- Managed cloud services.
- Virtualisation infrastructure.

## 6.5 Observations and Baselines

Bricklayer should distinguish between a resource and the observations collected about that resource.

An observation represents information captured at a particular time.

Examples:

- Current SSH configuration.
- Installed package versions.
- Filesystem utilisation.
- Running services.
- Listening ports.
- Kernel version.

Baselines represent an approved or expected state.

MVP functionality:

- Store time-stamped observations.
- Associate observations with resources.
- Support observation categories.
- Compare current observations against configured baselines.
- Record baseline changes.
- Identify deviations.

Future functionality:

- Historical state comparison.
- Baseline versioning.
- Environment-specific baselines.
- Baseline templates.
- Compliance profiles.
- Scheduled baseline assessments.

## 6.6 Configuration Drift Detection

Configuration drift occurs when actual infrastructure state differs from its expected or approved configuration.

Bricklayer should identify and report these differences.

MVP examples:

- SSH password authentication enabled when prohibited.
- Unexpected privileged user.
- Required firewall service disabled.
- Unapproved package installed.
- Required service stopped.
- Configuration value changed from an approved baseline.

Initial workflow:

1. Collect resource observations.
2. Retrieve the applicable baseline.
3. Compare observed and expected state.
4. Identify differences.
5. Create or update a finding.
6. Present evidence.
7. Propose an appropriate remediation where supported.

Drift detection should be deterministic and explainable.

Future functionality:

- File-level configuration monitoring.
- More detailed configuration snapshots.
- Infrastructure-as-code comparison.
- Terraform state comparison.
- Kubernetes configuration drift.
- Cross-environment drift analysis.
- Drift trends and historical reporting.

## 6.7 Security Posture and Policy Assessment

Bricklayer should provide a basic policy assessment engine.

The MVP should focus on a small number of useful, explainable Linux security policies.

Example policies:

- SSH root login must be disabled.
- SSH password authentication must be disabled where key-based access is required.
- Unnecessary privileged accounts should be identified.
- Required firewall services must be active.
- Critical security updates should not be excessively outdated.
- Selected insecure services should not be running.

Each policy should contain:

- Policy identifier.
- Name.
- Description.
- Category.
- Severity.
- Evaluation logic.
- Expected state.
- Applicable resource types.
- Remediation guidance.
- Policy version.
- Enabled or disabled status.

Policy evaluation should produce evidence-backed findings.

Future functionality:

- CIS benchmark mappings.
- Custom policy authoring.
- OPA/Rego integration.
- Compliance reporting.
- Policy inheritance.
- Organisation-specific policy packs.
- Cloud security posture assessments.
- Kubernetes security policies.

## 6.8 Findings Management

A finding represents an identified issue, policy violation, configuration deviation or operational concern.

MVP finding fields:

- Finding ID.
- Resource ID.
- Policy ID where applicable.
- Title.
- Description.
- Severity.
- Category.
- Status.
- Evidence.
- First detected timestamp.
- Last detected timestamp.
- Resolution timestamp.
- Associated remediation plan.

Proposed severity levels:

- Critical.
- High.
- Medium.
- Low.
- Informational.

Proposed statuses:

- Open.
- Acknowledged.
- In progress.
- Resolved.
- Accepted risk.
- False positive.

The system should deduplicate recurring findings instead of generating a new record for every repeated observation.

Future functionality:

- Finding correlation.
- Risk scoring.
- Business impact analysis.
- Ownership assignment.
- SLA tracking.
- Risk acceptance workflows.
- Integration with ticketing platforms.

## 6.9 Remediation Management

Bricklayer should provide a controlled mechanism for resolving supported findings.

The MVP should support two remediation execution approaches:

1. Native Bricklayer remediation engine.
2. Ansible integration.

### Native Remediation

The native engine should initially support a small set of explicitly allowlisted operations.

Examples:

- Enable an approved system service.
- Disable a selected insecure service.
- Correct a supported SSH configuration setting.
- Install an approved package.
- Remove a specifically identified package where policy permits.

The engine must not provide unrestricted remote shell execution.

### Ansible Integration

Bricklayer should support triggering approved Ansible playbooks or automation workflows.

The platform should be able to:

- Associate a remediation with an Ansible playbook.
- Supply validated parameters.
- Trigger execution.
- Capture execution status.
- Record output and errors safely.
- Verify the resulting resource state.

### Remediation Workflow

1. A finding is created.
2. Bricklayer identifies a supported remediation.
3. A remediation plan is generated.
4. The proposed change is presented to an authorised operator.
5. The operator reviews the plan.
6. The operator approves or rejects it.
7. The execution engine performs the approved operation.
8. Bricklayer collects new observations.
9. The platform verifies whether the issue was resolved.
10. The execution and verification results are recorded.

### Approval Requirements

Production changes should require approval by default.

Important safeguards:

- Approval must be tied to a specific remediation plan version.
- Material changes invalidate previous approval.
- Self-approval should be blocked by default.
- Execution should be idempotent where possible.
- Concurrent changes should be controlled.
- Execution should have timeouts and bounded output.
- Every action should be auditable.
- Failed verification should not automatically mark a finding as resolved.

Future functionality:

- Multi-stage approvals.
- Approval policies by environment.
- Scheduled remediation.
- Remediation windows.
- Rollback strategies.
- Change tickets.
- Remediation simulation.
- Automated remediation for explicitly authorised low-risk operations.

## 6.10 Audit and Operational History

Bricklayer should maintain an audit record of important platform activities.

MVP audit events:

- User login and administrative actions.
- Organisation changes.
- Environment changes.
- Agent enrollment and revocation.
- SSH discovery operations.
- Resource changes.
- Policy changes.
- Finding creation and updates.
- Remediation approval and rejection.
- Remediation execution.
- Verification outcomes.

Audit records should include:

- Actor.
- Action.
- Target resource.
- Timestamp.
- Relevant metadata.
- Outcome.

Sensitive credentials, tokens and secret values must never be written into audit logs.

Future functionality:

- Exportable audit records.
- External SIEM integration.
- Tamper-evident audit storage.
- Advanced operational timelines.
- Retention policies.

---

# 7. Operational Intelligence: The Long-Term Differentiator

The long-term vision for Bricklayer extends beyond infrastructure inventory and individual findings.

The platform should progressively understand relationships between infrastructure state, changes, security findings and operational outcomes.

## 7.1 Operational Change Ledger

Bricklayer should maintain a timeline of meaningful infrastructure events.

Illustrative scenario:

1. An engineer changes a server configuration.
2. Bricklayer detects a deviation from the approved baseline.
3. A security policy is violated.
4. A related service becomes unhealthy.
5. Bricklayer correlates the available evidence.
6. A finding is created with relevant context.
7. A remediation plan is proposed.
8. An authorised engineer approves the plan.
9. Bricklayer executes remediation through Ansible.
10. A new observation verifies the expected state.
11. The operational record is updated.

The goal is to connect otherwise fragmented operational information into an understandable sequence.

This is a strategic product direction, not a promise that the MVP will automatically identify every causal relationship.

## 7.2 Resource Relationships

Over time, Bricklayer should understand relationships such as:

- Virtual machine hosted on a hypervisor.
- Server belonging to an environment.
- Service running on a server.
- Container running on a host.
- Kubernetes workload running in a cluster.
- Application depending on a database.
- Resource managed by an automation system.

These relationships will support dependency-aware remediation and impact analysis.

## 7.3 Operational Context

A finding should eventually provide more than a technical description.

It should help an operator answer:

- What is affected?
- Where is it located?
- Who owns it?
- What depends on it?
- When did the issue begin?
- What changed recently?
- How severe is the issue?
- What is the recommended action?
- What could be affected by remediation?

---

# 8. System Architecture

## 8.1 Architecture Overview

The MVP should use a modular monolithic architecture.

This keeps deployment simple while preserving logical boundaries that can support future service extraction if necessary.

The system consists of:

1. React frontend.
2. Go backend/API.
3. PostgreSQL database.
4. Linux discovery agent.
5. SSH discovery worker.
6. Background job processing.
7. Remediation execution adapters.
8. Optional external integrations.

### High-Level Architecture

```mermaid
flowchart TB
    U[Platform Users]
    UI[React Web Dashboard]

    subgraph CP[Bricklayer Control Plane]
        API[Go API]
        AUTH[Authentication and RBAC]
        INV[Inventory and Resource Management]
        DISC[Discovery Management]
        POLICY[Policy and Drift Engine]
        FIND[Findings Management]
        REM[Remediation and Approval Engine]
        AUDIT[Audit and Event History]
        JOBS[Background Job Processor]
    end

    DB[(PostgreSQL)]

    subgraph INFRA[Managed Infrastructure]
        AGENT[Bricklayer Linux Agent]
        SSH[SSH Discovery]
        SERVERS[Linux Servers]
    end

    ANSIBLE[Ansible Integration]

    U --> UI
    UI --> API
    API --> AUTH
    API --> INV
    API --> DISC
    API --> POLICY
    API --> FIND
    API --> REM
    API --> AUDIT

    AUTH --> DB
    INV --> DB
    DISC --> DB
    POLICY --> DB
    FIND --> DB
    REM --> DB
    AUDIT --> DB
    JOBS --> DB

    AGENT -->|Outbound HTTPS| API
    SSH -->|Verified SSH| SERVERS
    JOBS --> DISC
    JOBS --> REM
    REM --> ANSIBLE
    AGENT --> SERVERS
```

## 8.2 Technology Stack

| Component | Proposed Technology | Purpose |
|---|---|---|
| Frontend | React | Web application |
| Frontend language | TypeScript | Type safety |
| Build tooling | Vite | Frontend development and build |
| Styling | Tailwind CSS | UI styling |
| Backend | Go | API and platform services |
| Database | PostgreSQL | Primary data store |
| Database migrations | Versioned SQL migrations | Schema management |
| Agent | Go | Lightweight Linux discovery |
| SSH discovery | Go SSH libraries | Agentless discovery |
| API | REST/JSON | Frontend, agent and integration communication |
| Background processing | PostgreSQL-backed jobs initially | Asynchronous operations |
| Containerisation | Docker | Packaging and deployment |
| Local deployment | Docker Compose | MVP installation |
| Testing | Go tests, frontend tests and integration tests | Quality assurance |
| CI/CD | GitHub Actions | Build, test and release automation |

These are proposed technologies for the initial implementation. The project should avoid introducing additional infrastructure components unless a clear requirement justifies them.

## 8.3 Backend Architecture

The backend should be organised as a modular monolith.

Proposed module structure:

```text
backend/
├── cmd/
│   └── api/
├── internal/
│   ├── auth/
│   ├── organisations/
│   ├── users/
│   ├── environments/
│   ├── resources/
│   ├── discovery/
│   ├── agents/
│   ├── ssh/
│   ├── observations/
│   ├── baselines/
│   ├── policies/
│   ├── findings/
│   ├── remediation/
│   ├── approvals/
│   ├── executions/
│   ├── verification/
│   ├── jobs/
│   ├── audit/
│   └── platform/
├── migrations/
├── pkg/
├── tests/
└── go.mod
```

Each module should own its business logic and expose well-defined interfaces.

The API layer should not contain business logic that belongs in domain modules.

## 8.4 Frontend Architecture

The frontend should use React and TypeScript.

Proposed structure:

```text
frontend/
├── src/
│   ├── app/
│   ├── components/
│   ├── layouts/
│   ├── pages/
│   ├── features/
│   │   ├── dashboard/
│   │   ├── organisations/
│   │   ├── environments/
│   │   ├── inventory/
│   │   ├── discovery/
│   │   ├── agents/
│   │   ├── policies/
│   │   ├── findings/
│   │   ├── remediation/
│   │   ├── approvals/
│   │   └── audit/
│   ├── hooks/
│   ├── services/
│   ├── types/
│   └── utils/
├── public/
└── package.json
```

### Proposed Navigation

- Overview
- Inventory
- Discovery
- Environments
- Findings
- Policies
- Remediation
- Approvals
- Activity / Audit
- Integrations
- Settings

### Dashboard Overview

The dashboard should communicate operational state rather than merely display decorative metrics.

Suggested MVP widgets:

- Total discovered resources.
- Resources by environment.
- Agent health.
- Recent discoveries.
- Open findings by severity.
- Configuration drift detected.
- Pending remediation approvals.
- Recent remediation executions.
- Recent operational activity.

Future dashboard capabilities:

- Infrastructure topology.
- Risk distribution.
- Operational trends.
- Environment comparison.
- Change impact summaries.
- Service dependency visualisation.

## 8.5 Database Architecture

PostgreSQL will serve as the system of record.

The data model should use relational tables for core entities and JSONB for flexible observation payloads.

Proposed core entities:

| Entity | Purpose |
|---|---|
| organisations | Organisation records |
| users | User identities |
| organisation_memberships | Organisation access |
| environments | Logical infrastructure environments |
| agents | Registered discovery agents |
| resources | Discovered infrastructure resources |
| resource_relationships | Relationships between resources |
| credentials | Protected credential references and metadata (future; MVP SSH secrets are never persisted) |
| observations | Time-stamped infrastructure observations |
| baselines | Expected configuration states |
| policies | Policy definitions |
| policy_versions | Versioned policy logic |
| findings | Identified issues |
| remediation_plans | Proposed remediation actions |
| approvals | Approval decisions |
| executions | Remediation execution records |
| verifications | Post-remediation checks |
| jobs | Background jobs |
| audit_events | Operational audit records |

### Database Design Requirements

- UUID primary keys.
- UTC timestamps.
- Organisation-level tenant scoping.
- Appropriate foreign keys and indexes.
- Versioned policies and remediation plans.
- Deduplicated findings.
- JSONB for flexible observations.
- Explicit resource identity rules.
- No plaintext secrets in ordinary application records.
- Retention policies for high-volume observations.

The database should remain the authoritative source of platform state.

## 8.6 Discovery Architecture

Both discovery methods should normalise information into the same domain model.

### Agent Flow

```mermaid
sequenceDiagram
    participant Admin
    participant UI as Bricklayer UI
    participant API as Control Plane
    participant DB as PostgreSQL
    participant Agent as Linux Agent

    Admin->>UI: Create enrollment token
    UI->>API: Request token
    API->>DB: Store hashed token
    API-->>UI: Return one-time token

    Admin->>Agent: Install and configure agent
    Agent->>API: Submit enrollment token
    API->>DB: Validate and consume token
    API-->>Agent: Issue agent identity and credential

    Agent->>Agent: Collect system observations
    Agent->>API: Submit observations
    API->>DB: Update resources and observations
    API-->>Agent: Acknowledge receipt
```

### SSH Flow

```mermaid
sequenceDiagram
    participant Admin
    participant UI
    participant API
    participant Server
    participant DB

    Admin->>UI: Enter target, pinned host key and one-time credential
    UI->>API: Submit discovery request over HTTPS
    API->>DB: Create target and running job without secret material
    API->>Server: Verify host key, connect and run fixed read-only commands
    Server-->>API: Return bounded discovery information
    API->>DB: Store observations, reconcile resource and complete job
    API-->>UI: Return discovery outcome
```

## 8.7 Remediation Architecture

Remediation should use a common execution interface.

The platform should not tightly couple findings to a particular automation engine.

Proposed interface:

```go
type RemediationExecutor interface {
    Validate(plan RemediationPlan) error
    Execute(plan RemediationPlan) (ExecutionResult, error)
    Verify(plan RemediationPlan) (VerificationResult, error)
}
```

Implementations:

- NativeExecutor.
- AnsibleExecutor.

The workflow should be:

```mermaid
flowchart TD
    A[Finding Identified]
    B[Generate Remediation Plan]
    C[Validate Plan]
    D[Submit for Approval]
    E{Approved?}
    F[Reject or Cancel]
    G[Execute Remediation]
    H[Collect New Observations]
    I{Expected State Verified?}
    J[Resolve Finding]
    K[Keep Finding Open and Record Failure]
    L[Audit Execution]

    A --> B --> C --> D --> E
    E -->|No| F
    E -->|Yes| G --> H --> I
    I -->|Yes| J
    I -->|No| K
    F --> L
    J --> L
    K --> L
```

Execution controls:

- Explicit action allowlists.
- Plan validation.
- Approval before production execution.
- Execution timeouts.
- Idempotency.
- Concurrency control.
- Bounded output.
- Audit history.
- Verification after execution.

---

# 9. Security Architecture

Security must be considered a foundational capability rather than an optional enhancement.

## 9.1 Authentication and Authorisation

- Secure password handling.
- Session security.
- Organisation-scoped authorisation.
- Role-based access control.
- API authentication.
- Short-lived enrollment credentials.
- Agent credential revocation.

## 9.2 Agent Security

- Outbound-only communication by default.
- TLS.
- Single-use enrollment tokens.
- Unique agent identities.
- Credential rotation support.
- Agent revocation.
- Least-privilege execution.
- No unrestricted remote command interface.

## 9.3 SSH Security

- Strict host-key verification.
- One-time password or private-key submission; credentials are not persisted.
- Read-only discovery.
- Command allowlisting.
- Connection and execution timeouts.
- Credential redaction.
- Audit records.

## 9.4 Remediation Security

- Explicit action allowlists.
- Approval-based execution.
- Version-bound approvals.
- Separation of approval and execution permissions.
- Safe handling of parameters.
- Execution isolation where applicable.
- Verification of resulting state.
- Complete audit trail.

## 9.5 Data Protection

- No plaintext credentials in logs.
- Secure storage of sensitive credentials.
- Encryption in transit.
- Encryption at rest where supported by the deployment environment.
- Organisation-level data isolation.
- Configurable retention.
- Safe handling of discovery output.

---

# 10. API Design

The platform should expose a versioned REST API.

Proposed base path:

```text
/api/v1
```

Initial endpoint groups:

### Authentication

```text
POST /api/v1/auth/login
POST /api/v1/auth/logout
GET  /api/v1/auth/me
```

### Organisations

```text
GET  /api/v1/organisations
POST /api/v1/organisations
GET  /api/v1/organisations/{id}
PATCH /api/v1/organisations/{id}
```

### Environments

```text
GET  /api/v1/environments
POST /api/v1/environments
GET  /api/v1/environments/{id}
PATCH /api/v1/environments/{id}
```

### Resources

```text
GET  /api/v1/resources
POST /api/v1/resources
GET  /api/v1/resources/{id}
GET  /api/v1/resources/{id}/observations
GET  /api/v1/resources/{id}/findings
```

### Discovery

```text
POST /api/v1/discovery/ssh
GET  /api/v1/discovery/jobs
GET  /api/v1/discovery/jobs/{id}
```

### Agents

```text
POST /api/v1/agents/enrollment-tokens
POST /api/v1/agents/enroll
POST /api/v1/agents/heartbeat
POST /api/v1/agents/observations
GET  /api/v1/agents
GET  /api/v1/agents/{id}
POST /api/v1/agents/{id}/revoke
```

### Policies

```text
GET  /api/v1/policies
POST /api/v1/policies
GET  /api/v1/policies/{id}
PATCH /api/v1/policies/{id}
POST /api/v1/policies/{id}/evaluate
```

### Findings

```text
GET  /api/v1/findings
GET  /api/v1/findings/{id}
PATCH /api/v1/findings/{id}
```

### Remediation

```text
GET  /api/v1/remediation/plans
POST /api/v1/remediation/plans
GET  /api/v1/remediation/plans/{id}
POST /api/v1/remediation/plans/{id}/approve
POST /api/v1/remediation/plans/{id}/reject
POST /api/v1/remediation/plans/{id}/execute
GET  /api/v1/remediation/executions/{id}
```

### Audit

```text
GET /api/v1/audit-events
```

The API contract should define:

- Request and response schemas.
- Validation rules.
- Authentication requirements.
- Authorisation requirements.
- Error formats.
- Pagination.
- Filtering.
- Idempotency behaviour.
- API versioning.

---

# 11. MVP Delivery Phases

The MVP should be developed in small, demonstrable milestones.

## M0 — Platform Foundations

**Objective:** Establish a working, secure and deployable application foundation.

Deliverables:

- Repository structure.
- Go backend.
- React frontend.
- PostgreSQL integration.
- Database migrations.
- Docker Compose deployment.
- Health and readiness endpoints.
- Environment-based configuration.
- Structured logging.
- Basic CI pipeline.
- Initial authentication foundation.
- API versioning.
- Test scaffolding.

Acceptance criteria:

- A developer can start the application locally.
- Frontend can communicate with backend.
- Backend can connect to PostgreSQL.
- Database migrations run successfully.
- Health endpoints report application status.
- CI runs build and test steps.
- No secrets are hardcoded in the repository.

## M1 — Organisation, Environment and Inventory

**Objective:** Establish the core resource management model.

Deliverables:

- Organisation management.
- User membership.
- Basic roles.
- Environment management.
- Resource model.
- Resource listing and detail pages.
- Resource tagging.
- Basic dashboard.
- Observation storage.
- Initial audit records.

Acceptance criteria:

- Users can create and manage an organisation.
- Users can create environments.
- Resources can be registered and queried.
- Resource data is organisation-scoped.
- Observations can be stored against resources.
- The dashboard displays inventory information.

## M2 — Linux Agent and SSH Discovery

**Objective:** Discover and register real infrastructure.

Deliverables:

- Go Linux agent.
- Enrollment-token workflow.
- Agent authentication.
- Agent heartbeat.
- System observation collection.
- Observation ingestion.
- Resource reconciliation.
- SSH target management.
- One-time SSH credential submission without persistence.
- Known-hosts verification.
- Read-only SSH discovery.
- Discovery job tracking.

Acceptance criteria:

- A Linux server can enroll an agent.
- The agent can report observations over outbound HTTPS.
- Bricklayer can identify the server in inventory.
- Agent heartbeat and last-seen status are visible.
- SSH discovery works without installing an agent.
- SSH discovery verifies host keys.
- Both methods produce the same resource representation.

## M3 — Baselines, Policies and Drift

**Objective:** Convert discovered infrastructure information into actionable findings.

Deliverables:

- Baseline management.
- Initial Linux security policies.
- Policy evaluation.
- Configuration drift comparison.
- Finding creation.
- Finding deduplication.
- Finding severity and status.
- Resource finding pages.

Acceptance criteria:

- Policies can be evaluated against observations.
- Deviations generate findings.
- Repeated findings are deduplicated.
- Findings contain supporting evidence.
- Operators can review and acknowledge findings.

## M4 — Approval and Remediation

**Objective:** Enable controlled remediation.

Deliverables:

- Remediation plan model.
- Native allowlisted actions.
- Approval and rejection workflow.
- Execution records.
- Ansible adapter foundation.
- Execution status.
- Post-execution verification.
- Audit history.

Acceptance criteria:

- A finding can produce a remediation plan.
- The plan can be reviewed.
- Production execution requires approval by default.
- Only approved, validated actions can execute.
- Execution results are recorded.
- Verification determines whether a finding is resolved.

## M5 — MVP Stabilisation and Release

**Objective:** Deliver a reliable self-hosted MVP.

Deliverables:

- Installation documentation.
- Upgrade and migration guidance.
- Security review.
- Integration tests.
- Agent packaging.
- Error handling improvements.
- Operational documentation.
- Release automation.
- Backup and recovery guidance.
- Demonstration environment.

Acceptance criteria:

- A new user can deploy Bricklayer using documented instructions.
- A Linux host can be discovered using either supported method.
- Inventory and findings are visible.
- A supported remediation can be approved and executed.
- The result can be verified.
- Important operations are auditable.

---

# 12. Future Product Roadmap

The following features represent proposed future capabilities, not MVP commitments.

## 12.1 Advanced Infrastructure Discovery

- Windows agent.
- Windows agentless discovery.
- Proxmox integration.
- VMware integration.
- AWS discovery.
- Azure discovery.
- GCP discovery.
- Kubernetes discovery.
- Docker discovery.
- Network device discovery.
- Storage infrastructure discovery.
- Cloud resource relationships.

## 12.2 Infrastructure Topology and Dependency Mapping

A visual representation of infrastructure resources and their relationships.

Potential capabilities:

- Host-to-VM relationships.
- VM-to-hypervisor relationships.
- Application-to-server relationships.
- Service-to-database relationships.
- Kubernetes cluster topology.
- Network dependency mapping.
- Infrastructure ownership mapping.
- Impact analysis.

## 12.3 Advanced Configuration Intelligence

- File-level configuration monitoring.
- Configuration snapshots.
- Infrastructure-as-code comparison.
- Terraform state integration.
- Ansible inventory integration.
- Cross-environment comparisons.
- Configuration history.
- Baseline templates.
- Change attribution.

## 12.4 Advanced Security and Compliance

- CIS benchmark support.
- Security policy packs.
- Vulnerability enrichment.
- Wazuh integration.
- Trivy integration.
- Cloud security posture.
- Kubernetes security posture.
- Compliance reports.
- Risk acceptance.
- Security finding correlation.

## 12.5 Advanced Remediation

- Additional automation adapters.
- AWX integration.
- Rundeck integration.
- Approval chains.
- Scheduled maintenance.
- Change windows.
- Rollback support.
- Remediation simulation.
- Dependency-aware execution.
- Automated low-risk remediation.
- Remediation policy templates.

## 12.6 Integrations Ecosystem

Potential integrations:

| Integration | Proposed Purpose |
|---|---|
| Ansible | Configuration and remediation automation |
| Wazuh | Security events and findings |
| NetBox | Infrastructure inventory and relationships |
| CloudQuery | Cloud resource discovery |
| Prometheus | Metrics context |
| OpenTelemetry | Telemetry and trace context |
| Kubernetes | Cluster and workload discovery |
| Proxmox | Virtualisation discovery |
| AWS | Cloud infrastructure discovery |
| Azure | Cloud infrastructure discovery |
| GCP | Cloud infrastructure discovery |
| GitHub | Infrastructure change and workflow context |
| GitLab | Infrastructure change and workflow context |
| Jira | Change and issue tracking |
| Slack | Operational notifications |

Integrations should be independently configurable and optional.

## 12.7 Operational Intelligence and Correlation

- Operational event timeline.
- Change correlation.
- Finding correlation.
- Resource dependency analysis.
- Change impact analysis.
- Incident context.
- Operational risk prioritisation.
- Root-cause investigation assistance.

## 12.8 AI-Assisted Operations

AI should be introduced only after Bricklayer has a reliable resource model, observation history, policy engine and remediation framework.

Potential capabilities:

- Natural-language infrastructure queries.
- Explain configuration drift.
- Summarise security findings.
- Recommend remediation.
- Explain remediation risks.
- Generate remediation plans.
- Correlate operational events.
- Assist incident investigations.

AI should not independently execute production changes.

Any AI-generated remediation should be validated against policy and the existing approval workflow.

An optional local model integration could support environments where data must remain within the organisation.

## 12.9 Advanced Enterprise Administration

Even while maintaining an open-source core, future administrative capabilities may include:

- Multi-organisation administration.
- Advanced identity federation.
- Granular access policies.
- External audit export.
- High availability.
- Distributed deployment.
- Multi-site management.
- Advanced retention and archival.
- Disaster recovery automation.

These are future architectural considerations, not requirements for the first release.

---

# 13. Features Explicitly Outside the Initial MVP

To maintain focus, the MVP should not attempt to become:

- A replacement for Terraform or OpenTofu.
- A replacement for Ansible.
- A Kubernetes distribution.
- A Prometheus replacement.
- A full SIEM or XDR platform.
- A complete vulnerability scanner.
- A full CI/CD platform.
- A cloud billing and FinOps platform.
- A general-purpose remote administration terminal.
- A fully autonomous infrastructure management system.

Bricklayer should integrate with mature tools for these functions where useful.

---

# 14. Deployment Architecture

## 14.1 Initial Deployment

The first release should use Docker Compose.

Proposed services:

```text
bricklayer/
├── frontend
├── api
├── worker
└── postgres
```

The worker can initially run as part of the backend process if the implementation remains simple, but background work should have clear boundaries so it can be separated later.

## 14.2 Deployment Requirements

- Docker Engine.
- Docker Compose.
- Persistent PostgreSQL storage.
- Configurable application secrets.
- TLS termination.
- Backup and restore procedure.
- Health checks.
- Database migration support.

## 14.3 Future Deployment Models

- Kubernetes Helm chart.
- High-availability deployment.
- External PostgreSQL.
- External secrets management.
- Distributed workers.
- Multi-site deployments.
- Air-gapped installation.
- Offline agent package distribution.

---

# 15. Scalability and Performance Considerations

The MVP should be designed to scale without prematurely adopting distributed infrastructure.

Initial considerations:

- Pagination for resource and finding queries.
- Database indexes for organisation, environment, resource and timestamp fields.
- Efficient observation storage.
- Background discovery jobs.
- Bounded agent payloads.
- Retry and backoff behaviour.
- Rate limiting.
- Job concurrency limits.
- Database connection pooling.
- Observation retention.

Future scaling options:

- Separate worker processes.
- Message broker such as NATS.
- Partitioned observation tables.
- Distributed discovery workers.
- Read replicas.
- Object storage for large historical artefacts.
- Horizontal API scaling.

NATS, Redis and graph databases should not be introduced simply because they are common in infrastructure platforms. Each should solve a demonstrated requirement.

---

# 16. Observability and Reliability

Bricklayer itself must be observable.

MVP requirements:

- Structured application logs.
- Health endpoint.
- Readiness endpoint.
- Background job status.
- Agent heartbeat.
- Discovery success and failure tracking.
- Remediation execution status.
- Database health monitoring.

Future functionality:

- OpenTelemetry instrumentation.
- Metrics endpoint.
- Distributed tracing.
- Prometheus integration.
- Grafana dashboards.
- Alerting integrations.
- Operational SLOs.

---

# 17. Product Success Metrics

The MVP should be measured by its ability to provide reliable infrastructure visibility and safe remediation.

Suggested metrics:

| Area | Metric |
|---|---|
| Discovery | Number of successfully discovered resources |
| Discovery | Discovery success rate |
| Agent | Active agents and heartbeat freshness |
| Inventory | Percentage of resources with complete core identity |
| Configuration | Number of detected drift events |
| Security | Findings by severity |
| Findings | Time from detection to acknowledgement |
| Remediation | Number of approved remediation plans |
| Remediation | Successful execution rate |
| Verification | Percentage of executions with verified outcomes |
| Operations | Time from finding detection to verified resolution |
| Reliability | API availability and job processing success |

Product adoption metrics:

- Number of active installations.
- Number of organisations using the platform.
- Number of managed resources.
- Number of active agents.
- Number of integrations enabled.
- Community contributions.
- Issue resolution and release cadence.

Metrics should be collected without requiring telemetry to leave a self-hosted installation. Any optional usage reporting must be transparent and opt-in.

---

# 18. Development and Engineering Principles

## 18.1 Modular Development

Maintain clear module boundaries.

Avoid unnecessary microservices during the MVP.

## 18.2 API-First Development

Define API contracts before implementing frontend features that depend on them.

## 18.3 Testable Architecture

Implement unit tests for business logic and integration tests for database-backed workflows.

Prioritise tests for:

- Authentication and authorisation.
- Tenant isolation.
- Agent enrollment.
- Observation ingestion.
- Resource identity.
- SSH host-key verification.
- Policy evaluation.
- Finding deduplication.
- Approval validation.
- Remediation execution.
- Post-remediation verification.

## 18.4 Secure Defaults

- No unrestricted shell execution.
- No automatic production remediation.
- No plaintext secrets.
- No unverified SSH host keys.
- No organisation data leakage.
- No silent failure of critical operations.

## 18.5 Backward Compatibility

Agent and API versions should be managed explicitly.

A control plane should be able to identify incompatible agent versions and communicate upgrade requirements.

## 18.6 Documentation

Every major capability should include:

- Feature documentation.
- API documentation.
- Configuration documentation.
- Security considerations.
- Deployment instructions.
- Troubleshooting guidance.

---

# 19. Suggested Repository Structure

A proposed monorepo layout:

```text
bricklayer/
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── SECURITY.md
├── CODE_OF_CONDUCT.md
├── docker-compose.yml
├── Makefile
├── .env.example
│
├── backend/
│   ├── cmd/
│   ├── internal/
│   ├── migrations/
│   ├── pkg/
│   └── tests/
│
├── frontend/
│   ├── public/
│   └── src/
│
├── agent/
│   ├── cmd/
│   ├── internal/
│   └── tests/
│
├── deploy/
│   ├── docker/
│   └── helm/
│
├── integrations/
│   ├── ansible/
│   ├── wazuh/
│   ├── netbox/
│   └── cloudquery/
│
├── docs/
│   ├── product/
│   ├── architecture/
│   ├── api/
│   ├── agent/
│   ├── discovery/
│   ├── policies/
│   ├── remediation/
│   ├── security/
│   ├── deployment/
│   └── development/
│
└── .github/
    └── workflows/
```

Directories for future integrations and Helm deployment can remain placeholders until implementation is justified.

---

# 20. Key Architectural Decisions

| Decision | Proposed Direction | Reason |
|---|---|---|
| Architecture | Modular monolith | Simpler initial development and deployment |
| Backend | Go | Efficient API, worker and agent implementation |
| Frontend | React and TypeScript | Component-based dashboard |
| Database | PostgreSQL | Reliable relational system of record |
| Agent | Go | Lightweight cross-platform potential |
| Discovery | Agent and SSH | Supports managed and agentless environments |
| Communication | Outbound HTTPS | Avoids requiring inbound access to servers |
| Job processing | PostgreSQL-backed initially | Reduces infrastructure dependencies |
| Remediation | Native engine and Ansible adapter | Supports controlled native actions and existing automation |
| Deployment | Docker Compose | Accessible initial installation |
| Authentication | Local authentication initially, OIDC-ready | Keeps MVP manageable |
| Policy evaluation | Explainable native policies initially | Avoids unnecessary policy-engine complexity |
| Observability | Structured logs and health endpoints initially | Establishes operational visibility |

These decisions should be recorded as architecture decision records and revised when implementation evidence justifies a change.

---

# 21. Product Risks and Mitigations

| Risk | Potential Impact | Mitigation |
|---|---|---|
| Excessive MVP scope | Delayed release | Keep the initial feature set narrow |
| Poor resource identity | Duplicate inventory | Use stable machine identifiers and reconciliation rules |
| Agent security weakness | Infrastructure compromise | Secure enrollment, revocation and least privilege |
| Unsafe SSH operations | Unauthorised changes | Fixed read-only discovery commands |
| Unsafe remediation | Production outages | Allowlisting, validation and approval |
| Excessive observation data | Database growth | Retention and collection controls |
| Integration complexity | Development delays | Optional adapters and phased integration |
| False-positive findings | Reduced trust | Evidence-backed policies and deduplication |
| Incorrect remediation | Operational damage | Plan validation and post-execution verification |
| Excessive infrastructure dependencies | Difficult deployment | Start with PostgreSQL and the application services |
| Unclear product differentiation | Weak adoption | Validate operational intelligence workflows with platform teams |

---

# 22. MVP Demonstration Scenario

A successful MVP demonstration should show the complete lifecycle of a real infrastructure issue.

**Scenario: Detect and remediate insecure SSH configuration.**

1. An administrator deploys Bricklayer.
2. The administrator creates an organisation and production environment.
3. A Linux server is enrolled using the Bricklayer agent.
4. The agent reports its system information.
5. Bricklayer adds the server to the inventory.
6. A security policy checks the SSH configuration.
7. The policy identifies that root login is enabled.
8. Bricklayer creates a high-severity finding with supporting evidence.
9. Bricklayer proposes a supported remediation plan.
10. An authorised operator reviews and approves the plan.
11. Bricklayer executes the approved remediation.
12. The agent collects fresh observations.
13. Bricklayer verifies that root login is disabled.
14. The finding is marked resolved.
15. The execution, approval and verification are visible in the audit history.

The same scenario should also be demonstrable through SSH-based discovery.

This demonstrates the central Bricklayer value proposition:

**Discover → Understand → Secure → Remediate → Verify.**

---

# 23. Product Release Definition

The first meaningful Bricklayer MVP should be considered ready when an organisation can:

1. Deploy Bricklayer on its own infrastructure.
2. Create an organisation and environments.
3. Discover Linux servers using an agent.
4. Discover Linux servers using SSH.
5. Maintain a unified infrastructure inventory.
6. Collect and store system observations.
7. Evaluate a basic set of configuration and security policies.
8. Detect and report configuration drift.
9. Review evidence-backed findings.
10. Generate supported remediation plans.
11. Approve or reject proposed production changes.
12. Execute supported remediation safely.
13. Verify the resulting infrastructure state.
14. Review an auditable operational history.

The MVP does not need advanced AI, complex topology mapping, dozens of integrations or autonomous remediation to deliver meaningful value.

A reliable end-to-end operational workflow is more important than a large number of disconnected features.

---

# 24. Long-Term Product Direction

Bricklayer should evolve from a discovery and configuration intelligence tool into a broader infrastructure operations intelligence platform.

The long-term product should understand:

- What infrastructure exists.
- How infrastructure is connected.
- How infrastructure is configured.
- What has changed.
- Which changes matter.
- What risks exist.
- Which services may be affected.
- What remediation is appropriate.
- Who should approve the action.
- Whether the remediation worked.

The strategic ambition is to provide an operational layer that connects existing infrastructure systems and enables teams to manage infrastructure changes with better context, control and accountability.

Bricklayer should remain useful as a standalone self-hosted platform while becoming more capable as users enable additional integrations.

**Bricklayer — Discover. Understand. Secure. Remediate.**

---

# 25. Immediate Engineering Priorities

For the current MVP implementation, the recommended order is:

1. Establish the repository, development environment and CI.
2. Implement the Go API and PostgreSQL migrations.
3. Implement authentication and organisation isolation.
4. Implement environment and resource management.
5. Build the React dashboard and inventory pages.
6. Implement observation ingestion.
7. Build the Linux agent enrollment protocol.
8. Implement agent heartbeat and system discovery.
9. Implement SSH-based discovery with verified host keys.
10. Normalise agent and SSH data into one resource model.
11. Implement baselines and initial policies.
12. Implement finding creation and deduplication.
13. Implement remediation plans and approvals.
14. Implement the native allowlisted remediation executor.
15. Add Ansible integration.
16. Implement post-remediation verification.
17. Complete security testing, deployment documentation and release packaging.

**Recommended engineering priority:** Build a complete vertical slice before expanding horizontally. A single Linux server discovered through either method, assessed against a policy, remediated through an approved action and successfully verified is a stronger MVP milestone than a dashboard containing many incomplete features.
