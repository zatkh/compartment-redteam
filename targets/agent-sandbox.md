# agent-sandbox Profile

- Profile revision: `cd0761d5001baaf293460cd382ee318744d6b249` (shallow clone).
- Isolation class: `k8s-orchestrator`. Load the [orchestration assurance skill](../.github/skills/sandbox-orchestration-assurance/SKILL.md).
- Role: Kubernetes SIG Apps controller for `Sandbox`, `SandboxTemplate`,
  `SandboxClaim` and `SandboxWarmPool`, plus a sandbox router and an in-pod
  daemon. Isolation comes from the cluster's `runtimeClassName` (for example
  [gVisor](gvisor.md) or [Kata](kata-containers.md)) and NetworkPolicy.

## Required Inputs

- [Threat model](../../agent-sandbox/docs/security/threat_model.md): reserved
  label filtering, managed NetworkPolicy, token automount and RBAC guidance.
- [Router README](../../agent-sandbox/sandbox-router/README.md): authorizer
  modes and header contract. It states that `AllowAll` is the default
  authorizer and that the `X-Sandbox-Pod-IP` class check (rejecting loopback,
  link-local, multicast and unspecified) is then the only SSRF defense.
- [Testing guide](../../agent-sandbox/docs/testing.md), [SECURITY.md](../../agent-sandbox/SECURITY.md).

## Deciding Sources

| Area | Start here |
|---|---|
| CRD types and validation | [api/v1beta1/sandbox_types.go](../../agent-sandbox/api/v1beta1/sandbox_types.go) |
| Core controller (labels, pods, services, NetworkPolicy) | [controllers/sandbox_controller.go](../../agent-sandbox/controllers/sandbox_controller.go) |
| Extension controllers (templates, claims, warm pools) | [extensions/controllers](../../agent-sandbox/extensions/controllers) |
| Router authorization | [sandbox-router/authz](../../agent-sandbox/sandbox-router/authz) (`tokenreview.go`, `scopedtoken.go`, `scopedtoken_v2.go`, `identity.go`) |
| Router proxying | [sandbox-router/proxy](../../agent-sandbox/sandbox-router/proxy) |
| In-pod daemon | [packages/sandboxd](../../agent-sandbox/packages/sandboxd) |
| Deployment RBAC | [k8s](../../agent-sandbox/k8s) |

## Attacker Tiers

Sandboxed workload, network client of the router, tenant with Sandbox or
SandboxClaim create rights in a namespace, cluster user able to set
`runtimeClassName`, operator (trusted).

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| agent-sandbox-RTR-001 | P0 | With the default authorizer, a client cannot reach another tenant's sandbox or a non-sandbox cluster IP (RFC1918 services, API server) through `X-Sandbox-Pod-IP` or `X-Sandbox-ID`. | router header handling, `authz` |
| agent-sandbox-RTR-002 | P0 | Scoped tokens bind namespace, name, UID, port, method and path; replay to another target fails. | `scopedtoken_v2.go` |
| agent-sandbox-LBL-001 | P0 | Reserved labels from user pod templates are stripped on create and on adoption, including warm-pool adoption. | `sandbox_controller.go`, extension controllers |
| agent-sandbox-NP-001 | P0 | Managed NetworkPolicy blocks metadata and private ranges and is enforced by the CNI. | controller NetworkPolicy generation |
| agent-sandbox-RTC-001 | P0 | Tenants cannot drop or change `runtimeClassName` to a weaker runtime unless admission allows it. | CRD validation, templates |
| agent-sandbox-TOK-001 | P1 | Service account tokens are not automounted in sandboxes created without a template. | pod spec generation |
| agent-sandbox-SBD-001 | P1 | sandboxd APIs are reachable only by the intended principal and confine file paths. | `packages/sandboxd` |
| agent-sandbox-WP-001 | P1 | Warm-pool pods carry no state or identity from previous claims. | warm pool controller |

## Evidence Gaps

All runtime cases need a kind or test cluster with the selected CNI and runtimeClass.
