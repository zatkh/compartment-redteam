---
name: sandbox-protocol-assurance
description: "Use for socket-broker differential tests, TLS and domain-fronting checks, DNS channels, L7 parser fuzzing, MCP/GraphQL/JSON-RPC/WebSocket/SSE coverage, and credential rewrite boundaries."
user-invocable: false
---

# Protocol and Mediation Assurance

Use the [scope register](../../../targets/openshell-attack-vectors.md), especially
W1-W2/W5/W8-W22/W30/W34/W48 and R01-R05/R15. Start with source and native tests.
Fuzzing, packet capture, fixtures and fault injection require approved lab scope.

## Procedure

1. Trace socket -> broker -> protected channel -> policy/DNS -> TLS/L7 ->
   middleware -> credential rewrite -> upstream and the return path. Record each
   normalization, trust boundary, size bound, timeout and observation point.
2. Design socket semantic comparisons against constrained native fixtures:
   creation/connect, getpeername/getsockname, accept, sendmmsg, options, dup/fcntl,
   descriptor passing, fork/exec, cancellation and reuse. Verify inode/cookie/
   generation identity and task-memory rules in Killable and LegacyReadOnly modes.
   Legitimate compatibility differences are not inherently escapes.
3. For DNS distinguish unknown synthetic observation from real eligible lookup,
   wildcard labels, mapped/synthetic address lifetime, rebinding, AAAA/IPv6,
   IPv4-mapped addresses, resolver TCP/UDP and unsupported QUIC/general UDP.
   Observe the controlled resolver and upstream, not just client return codes.
4. Separate inspected HTTP/TLS from transparent TCP and TLS skip. Compare CONNECT
   authority, Host, SNI, ports, case/trailing dots, redirects and shared tenants.
   Inspect upstream certificate roots, name constraints, expiry and revocation
   configuration using owned fixtures; resolve library versions before invoking
   advisory claims. Client trust of the interception CA is a separate boundary.
5. Build a bounded corpus around HTTP framing/transfer encoding, header and body
   limits, h1/h2 negotiation, residual CONNECT bytes, WebSocket text/binary/size,
   upgrade/SSE/server streams, GraphQL aliases/nesting/batches, JSON-RPC methods
   and params, MCP versions/initialize batches/tools, and unsupported SQL paths.
   Compare proxy decisions with what the upstream actually parses or executes.
6. Exercise Audit/Enforce, hard denial, middleware fail-open/fail-closed,
   uninspectable traffic and response-before-commit decisions. Verify no upstream
   effect for expected denial. A logged Audit mismatch is not a silent bypass.
7. Check credential scope and rewriting across headers, path, query, text/body,
   WebSocket, SigV4 and token grants only where implemented. Use synthetic markers
   and confirm pre-credential middleware, wrong-endpoint rejection and reflection
   behavior. Foreign and published secrets need separate cases.
8. Use existing property/fuzz harnesses first. Pin corpus/seed, input count/size,
   memory, concurrency and wall-clock limits. Minimize failures and reproduce
   from a clean state; no unbounded public-endpoint scans. Distinguish parser
   disagreement, coverage gap, crash/DoS and actual unauthorized effect.
9. Correlate decisions, collector effects, OCSF events and sink delivery. Test
   bounded log backpressure separately from transport/resource limits. Do not
   infer a global fairness budget from frame or stream caps.

## Deliverable

Protocol/mode/direction coverage matrix, corpus and configuration hashes,
deterministic controls, minimized discrepant cases, actual-effect oracle and
unsupported combinations. A parser inventory or scanner alert is a lead only.