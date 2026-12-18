# OpenSandbox Profile

- Profile revision: `5ba04f9274d8db794fe12ec95fc4b830ec871260` (shallow clone).
- Isolation class: `multi-backend-service`. Load the [orchestration assurance skill](../.github/skills/sandbox-orchestration-assurance/SKILL.md).
- Role: FastAPI lifecycle server with Docker and Kubernetes backends, an
  in-sandbox execution daemon (`execd`), egress and ingress components, a
  Kubernetes operator, CLI and multi-language SDKs. Kubernetes mode can route
  template requests to a FastSandbox path built on agent-sandbox.

## Required Inputs

- [Architecture](../../OpenSandbox/docs/architecture/index.md) and
  [network architecture](../../OpenSandbox/docs/architecture/network).
- [SECURITY.md](../../OpenSandbox/SECURITY.md), [AGENTS.md](../../OpenSandbox/AGENTS.md).
- API contracts: [sandbox-lifecycle.yml](../../OpenSandbox/specs/sandbox-lifecycle.yml),
  [execd-api.yaml](../../OpenSandbox/specs/execd-api.yaml), [egress-api.yaml](../../OpenSandbox/specs/egress-api.yaml).

## Deciding Sources

| Area | Start here |
|---|---|
| Authentication middleware | [middleware/auth.py](../../OpenSandbox/server/opensandbox_server/middleware/auth.py) |
| Lifecycle API and backend routing | [api/lifecycle.py](../../OpenSandbox/server/opensandbox_server/api/lifecycle.py) |
| Proxy into sandboxes | [api/proxy.py](../../OpenSandbox/server/opensandbox_server/api/proxy.py), [services/endpoint_auth.py](../../OpenSandbox/server/opensandbox_server/services/endpoint_auth.py) |
| Docker backend (containers, volumes, networking) | [services/docker](../../OpenSandbox/server/opensandbox_server/services/docker) |
| Kubernetes backend | [services/k8s](../../OpenSandbox/server/opensandbox_server/services/k8s) |
| In-sandbox daemon | [components/execd](../../OpenSandbox/components/execd) |
| Egress enforcement and credential vault | [components/egress](../../OpenSandbox/components/egress) |
| Operator | [kubernetes](../../OpenSandbox/kubernetes) |

## Source-Supported Leads at Profile Revision

These were read in source but not tested. Re-check line numbers at run time.

- `AuthMiddleware.dispatch` skips authentication entirely when no API key and no
  tenant provider are configured (`auth.py` lines 85-87). Determine the shipped
  default and whether startup warns or refuses on a non-loopback listener.
- In single-tenant mode, requests matching the proxy route pattern skip API-key
  checks (`auth.py` lines 82-83), so access to a sandbox's proxied ports relies on
  the sandbox ID and any endpoint authentication. Check ID entropy and
  `endpoint_auth.py`.
- Exempt paths are matched with `startswith` (`auth.py` line 79), so any route
  whose path begins with `/health`, `/version`, `/docs`, `/redoc` or
  `/openapi.json` is unauthenticated. Enumerate registered routes for collisions.

## Attacker Tiers

Unauthenticated network client, API tenant, other tenant, sandboxed workload,
image or template author, Kubernetes user with operator CRD rights.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| opensandbox-AUTH-001 | P0 | The server cannot run unauthenticated on a reachable interface without an explicit, logged opt-in. | `auth.py`, config defaults |
| opensandbox-PRX-001 | P0 | Proxy access to a sandbox requires authorization bound to that sandbox, not just knowledge of its ID. | `auth.py`, `proxy.py`, `endpoint_auth.py` |
| opensandbox-TEN-001 | P0 | In multi-tenant mode every lifecycle, snapshot and proxy operation checks tenant ownership. | `lifecycle.py`, services |
| opensandbox-VOL-001 | P0 | Tenants cannot mount host paths such as the container runtime socket or `/` unless allowed by configuration. | `services/docker/volumes.py`, Kubernetes service |
| opensandbox-RT-001 | P1 | Requested secure runtimes (gVisor, Kata) cannot be silently downgraded. | Docker and Kubernetes runtime selection |
| opensandbox-EGR-001 | P1 | Egress policy is enforced outside the workload's control; the workload cannot modify its own policy or vault. | `components/egress` |
| opensandbox-EXD-001 | P1 | execd file APIs confine paths and are reachable only through authorized routes. | `components/execd` |
| opensandbox-LOC-001 | P2 | Proxy rewriting of `Location` and headers cannot redirect clients to unintended origins. | `proxy.py` |

## Evidence Gaps

Runtime cases need a local Docker host or Kubernetes cluster. FastSandbox depends
on an agent-sandbox deployment.
