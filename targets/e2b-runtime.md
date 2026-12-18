# e2b-runtime Profile

- Profile revision: `7329799f40d7068e7bf1cfe06118451ba4f07cda` (shallow clone).
- Isolation class: `cloud-runtime`. Load the [orchestration](../.github/skills/sandbox-orchestration-assurance/SKILL.md)
  and [VMM](../.github/skills/sandbox-vmm-assurance/SKILL.md) assurance skills.
- Role: E2B control plane and data plane: REST API, orchestrator driving
  [Firecracker](firecracker.md) microVMs with snapshot resume, an in-VM daemon
  (`envd`), client proxy, template builds, egress firewall and secrets store.

## Required Inputs

- [Architecture](../../e2b-runtime/docs/ARCHITECTURE.md): services, auth,
  placement, rate limits, secrets, workload identity, networking and snapshots.
- [CLAUDE.md](../../e2b-runtime/CLAUDE.md), [OpenAPI spec](../../e2b-runtime/spec/openapi.yml).
  No SECURITY.md at this revision.
- Firecracker pin: `FIRECRACKER_VERSION` in
  [build-sandbox-template action](../../e2b-runtime/.github/actions/build-sandbox-template/action.yml)
  and `firecracker-go-sdk` in [orchestrator go.mod](../../e2b-runtime/packages/orchestrator/go.mod).

## Deciding Sources

| Area | Start here |
|---|---|
| API handlers, auth and middleware | [packages/api/internal/handlers](../../e2b-runtime/packages/api/internal/handlers), [middleware](../../e2b-runtime/packages/api/internal/middleware), [packages/auth](../../e2b-runtime/packages/auth) |
| Team and sandbox ownership | [packages/api/internal/team](../../e2b-runtime/packages/api/internal/team), [sandbox](../../e2b-runtime/packages/api/internal/sandbox) |
| Secrets store | [packages/api/internal/secretsstore](../../e2b-runtime/packages/api/internal/secretsstore) |
| Orchestrator and Firecracker | [packages/orchestrator](../../e2b-runtime/packages/orchestrator), [fc/memory.go](../../e2b-runtime/packages/orchestrator/pkg/sandbox/fc/memory.go) |
| Sandbox networking and firewall | [pkg/sandbox/network](../../e2b-runtime/packages/orchestrator/pkg/sandbox/network), [pkg/tcpfirewall](../../e2b-runtime/packages/orchestrator/pkg/tcpfirewall) |
| In-VM daemon | [packages/envd](../../e2b-runtime/packages/envd), [process.proto](../../e2b-runtime/packages/envd/spec/process/process.proto), [filesystem.proto](../../e2b-runtime/packages/envd/spec/filesystem/filesystem.proto) |
| Edge routing | [packages/client-proxy](../../e2b-runtime/packages/client-proxy) |

## Attacker Tiers

Sandboxed workload, API tenant, other tenant, template author, network client of
the client proxy, operator (trusted).

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| e2b-runtime-TEN-001 | P0 | Every sandbox, template, snapshot and secret operation checks team ownership. | API handlers, `team`, `sandbox` |
| e2b-runtime-PRX-001 | P0 | The client proxy only routes authorized traffic to the owning sandbox. | `client-proxy` |
| e2b-runtime-ENVD-001 | P0 | envd requires per-sandbox authentication and confines filesystem paths. | `packages/envd` |
| e2b-runtime-FW-001 | P0 | Per-sandbox egress rules block metadata and internal ranges; domain rules cannot be bypassed via SNI/Host mismatch. | `network`, `tcpfirewall` |
| e2b-runtime-SNAP-001 | P0 | Resumed or forked sandboxes from one snapshot do not share entropy, credentials or identities across tenants. | snapshot resume path |
| e2b-runtime-SEC-001 | P1 | Secret values are never written to environment, logs or spans when the design injects them at egress. | `secretsstore`, egress |
| e2b-runtime-FC-001 | P1 | The pinned Firecracker version includes relevant fixes and runs under the jailer with seccomp. | `FIRECRACKER_VERSION`, orchestrator launch |
| e2b-runtime-TPL-001 | P1 | Template builds pin base images by digest and cannot access other tenants' layers or caches. | template manager |

## Evidence Gaps

Full deployment needs Nomad or Kubernetes, object storage and KVM hosts. Never
target the hosted E2B service.
