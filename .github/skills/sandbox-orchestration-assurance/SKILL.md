---
name: sandbox-orchestration-assurance
description: "Use for control planes, SDKs, gateways and controllers (agent-sandbox, OpenSandbox, E2B, e2b-runtime API/orchestrator, microsandbox control plane, ToolHive, Kata shim and agent APIs, OpenShell gateway): authentication, tenant binding, backend selection, in-sandbox daemons, routers and proxies, templates, warm pools, snapshots and secrets."
user-invocable: false
---

# Orchestration and Control-Plane Assurance

The isolation engine is usually somewhere else. These targets decide who may
create, reach, modify and destroy sandboxes, which backend runs them, and what
credentials and network paths they receive. Most high-impact issues here are
authorization, tenant-binding and default-configuration problems.

Knowledge base: use sections 1 and 10 of the [hunt playbooks](../sandbox-vuln-kb/reference/hunt-playbooks.md)
and seed variants for the `identity-endpoint`, `pool-lifecycle`,
`shared-storage`, `credential-broker`, `egress-proxy`, `mcp-protocol` and
`tool-metadata` interfaces.

## Source Map

1. **Identity**: every authentication mode (API keys, JWT/OIDC, Kubernetes
   TokenReview, signed scoped tokens, mTLS, allow-all development modes), where
   each is validated, and which routes are exempt.
2. **Authorization and tenant binding**: how a request's principal is bound to
   the sandbox, template, snapshot or volume it names. Look for ID-only lookups,
   prefix routing, and client-supplied tenant headers.
3. **Backend selection**: how runtime class, hypervisor, image or template is
   chosen, whether a tenant can request a weaker backend, and fallback behavior
   when the preferred backend is unavailable.
4. **Data plane**: routers and proxies into sandboxes (header-based routing,
   pod-IP forwarding, path rewriting, WebSocket upgrades), and in-sandbox daemons
   (process, file and PTY APIs) and who can reach them.
5. **Workload spec**: fields a tenant controls (pod templates, volumes, host
   paths, capabilities, service account tokens, environment) and the admission or
   validation that constrains them.
6. **Network policy**: generated NetworkPolicy, nftables or sidecar rules, their
   defaults, metadata and RFC1918 handling, and dependence on the CNI or host.
7. **Lifecycle state**: warm pools and claims, pause, resume, fork and snapshot
   ownership, cleanup on delete, finalizers and orphaned resources.
8. **Secrets and credentials**: how secrets reach workloads (environment, files,
   egress-time injection), redaction in logs and traces, and token scope.
9. **Supply chain inputs**: template builds, image pulls by tag or digest,
   registry credentials and cached layers.

## Case Families

| Family | Invariant to test | Typical oracle |
|---|---|---|
| OR-01 AuthN modes | Weak or development modes are not reachable in production configuration. | Defaults, startup validation and documentation. |
| OR-02 Tenant binding | Every object access checks the caller's ownership, not just existence. | Two-tenant principal/action matrix. |
| OR-03 Backend downgrade | Tenants cannot select or fall back to a weaker isolation backend. | Admission source; rejected weaker request. |
| OR-04 Router/proxy | Routing cannot be steered to other tenants, the host or metadata endpoints. | Header and IP validation source; denied target. |
| OR-05 In-sandbox daemon | Daemon APIs are reachable only by the intended principal and validate paths. | Listener binding and auth; path traversal tests. |
| OR-06 Spec hardening | Host paths, privileged flags and token automount are rejected or defaulted safely. | Admission rules and generated pod or container spec. |
| OR-07 Network policy | Generated rules deny metadata and private ranges by default; enforcement is separately verified. | Rendered policy plus lab packet test. |
| OR-08 Lifecycle | Reused, paused or forked sandboxes do not leak state or identity across tenants. | Marker absent after reuse; ownership retained. |
| OR-09 Secrets | Secrets are not placed in environment, logs or spans when the design says otherwise. | Source and log review with synthetic markers. |
| OR-10 Supply chain | Images and templates are pinned or verified as documented. | Digest handling source. |

## Rules

- Client SDK checks never establish server-side enforcement. Verify every claim
  at the server or controller.
- An operator granting broad authority by configuration is a configuration
  hazard, not an authorization bypass. Record the default and who can set it.
- Kubernetes API acceptance of a NetworkPolicy is not packet-level enforcement;
  keep CNI-dependent cases blocked until measured.
- Do not contact hosted services (for example a vendor's cloud API) as part of
  testing. Use a local deployment in an approved lab.
