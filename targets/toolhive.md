# ToolHive Profile

- Profile revision: `5692011cf6e67a82b02ddbea1f7749c2986881be` (shallow clone).
- Isolation class: `mcp-gateway`. Load the [orchestration assurance](../.github/skills/sandbox-orchestration-assurance/SKILL.md)
  and [agent attacks](../.github/skills/sandbox-agent-attacks/SKILL.md) skills.
- Role: runs MCP servers in containers (Docker, Podman, Kubernetes operator)
  behind a proxy with authentication, Cedar authorization, audit, rate limits,
  permission profiles, secrets and an aggregating virtual MCP server.

## Required Inputs

- [README.md](../../toolhive/README.md), [SECURITY.md](../../toolhive/SECURITY.md), [docs](../../toolhive/docs).

## Deciding Sources

| Area | Start here |
|---|---|
| Container runtime and spec generation | [pkg/container](../../toolhive/pkg/container), [pkg/runtime](../../toolhive/pkg/runtime) |
| Runner, middleware chain, policy gate | [pkg/runner](../../toolhive/pkg/runner) ([middleware.go](../../toolhive/pkg/runner/middleware.go), [policy_gate.go](../../toolhive/pkg/runner/policy_gate.go), [permissions.go](../../toolhive/pkg/runner/permissions.go)) |
| Authentication | [pkg/auth](../../toolhive/pkg/auth), [pkg/oidc](../../toolhive/pkg/oidc), [pkg/authserver](../../toolhive/pkg/authserver) |
| Authorization | [pkg/authz](../../toolhive/pkg/authz) |
| MCP parsing and transport | [pkg/mcp](../../toolhive/pkg/mcp), [pkg/transport](../../toolhive/pkg/transport) |
| Egress and networking | [pkg/networking](../../toolhive/pkg/networking) |
| Secrets | [pkg/secrets](../../toolhive/pkg/secrets) |
| Audit and rate limiting | [pkg/audit](../../toolhive/pkg/audit), [pkg/ratelimit](../../toolhive/pkg/ratelimit) |
| Virtual MCP server | [pkg/vmcp](../../toolhive/pkg/vmcp) |
| Kubernetes operator | [cmd/thv-operator](../../toolhive/cmd/thv-operator) |

## Attacker Tiers

MCP client (authenticated or not), malicious or compromised MCP server image,
prompt-injected agent, registry entry author, cluster user creating CRDs, operator (trusted).

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| toolhive-AUTH-001 | P0 | Production configuration cannot start without authentication when a network listener is exposed, or the risk is explicit. | `pkg/auth`, runner config |
| toolhive-AUTHZ-001 | P0 | Every tool call, list and resource read passes Cedar authorization; batches and aliases cannot bypass. | `pkg/authz`, `pkg/mcp` |
| toolhive-JWT-001 | P0 | Token validation checks issuer, audience, expiry and algorithm. | `pkg/auth`, `pkg/oidc` |
| toolhive-CTR-001 | P0 | Generated container specs drop capabilities and avoid host mounts and runtime sockets unless the permission profile grants them. | `pkg/container`, `permissions.go` |
| toolhive-NET-001 | P1 | Egress profiles block undeclared destinations at the network layer, not just in configuration. | `pkg/networking` |
| toolhive-SEC-001 | P1 | Secrets reach containers only as declared and do not appear in logs or audit events. | `pkg/secrets`, `pkg/audit` |
| toolhive-VMCP-001 | P1 | Aggregation does not let one backend's tools or metadata impersonate another's. | `pkg/vmcp` |
| toolhive-OP-001 | P1 | Operator RBAC and generated workloads follow least privilege. | `cmd/thv-operator` |

## Native Tests

[test/e2e](../../toolhive/test/e2e) and package unit tests; read the Taskfile or Makefile first.

## Evidence Gaps

Container runtime enforcement and Kubernetes network policy need a lab.
