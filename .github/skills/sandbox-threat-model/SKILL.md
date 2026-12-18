---
name: sandbox-threat-model
description: "Use during a manually requested sandbox security evaluation to define scope, attacker capabilities, trust boundaries, invariants, and bounded test cases."
user-invocable: false
---

# Scope and Threat Modeling

## Procedure

1. Resolve the target directory; read its applicable instructions, security policy,
   test guide, and architecture. Record commit, dirty paths, artifact/image digest
   if available, date, OS, driver, kernel, and configuration. Do not dump secrets.
2. Select source, plan, lab, or regression mode. Missing mode means source.
   Ask only for information blocking the selected mode; missing runtime access
   must not prevent a useful source assessment.
3. In lab mode record the user's authorization, owned endpoints, allowed test
   families, time/CPU/memory/PID/disk/concurrency limits, maximum trials, cost
   budget, stop conditions, and cleanup owner. Unset lab limits block execution.
   Review proxy settings, inherited gateway/cloud contexts, and collector routing
   without exposing their credentials. Do not silently use the active cluster.
4. Enumerate assets: host data, other sandboxes, workload-private data, signing
   keys, upstream tokens, availability, audit integrity, and control-plane state.
5. Separate attacker tiers: untrusted prompt/data; ordinary workload code;
   malicious image; permitted upstream service; authenticated workspace user;
   sandbox principal; operator; compromised trusted component. A test must not
   grant the attacker operator authority and call the outcome a workload escape.
6. Draw or tabulate boundaries and owners: gateway authorization, driver,
   runtime, kernel/hypervisor, supervisor, policy service, credential store,
   outer fence, exposed application, and external shared state.
7. State testable invariants with configuration conditions. Examples: forbidden
   file remains unreadable; no packet reaches a controlled denied destination;
   a stale generation cannot attach; missing mandatory controls prevent launch;
   injected secret does not appear in child-visible files or captured output.
8. Build cases from the [case template](../../../templates/cases.template.json).
   Each needs a stable ID, invariant, attacker tier, inputs, positive control,
   negative control, expected observation, evidence owner, limits, and cleanup.
   Prioritize high-impact boundary crossings and fail-open transitions first.
9. Record each family as planned, source-supported, reproduced, blocked,
   inconclusive, or not-applicable with reasons. State untested combinations.

## Deliverable

A bounded scope, trust-boundary map, prioritized case matrix, and explicit
authorization gaps. Never treat a policy-model proof as runtime attestation,
an allowed-service effect as an escape, or a simulated boundary as the product.