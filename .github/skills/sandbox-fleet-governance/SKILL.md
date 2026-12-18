---
name: sandbox-fleet-governance
description: "Use for recursive sandbox creation, delegation, cross-tenant authority, aggregate quotas, policy drift and prover scope, approval workflows, HA, detection, and end-to-end revocation."
user-invocable: false
---

# Fleet Governance, Policy and Response

Use the [scope register](../../../targets/openshell-attack-vectors.md) and the
code audit's creation/coordination and deployment acceptance sections. This
skill designs tests; it does not authorize fleet creation or fault injection.

## Procedure

1. Build a principal/action matrix: anonymous caller, sandbox JWT, own/other
   sandbox, workspace User/Admin, platform admin, scoped user credential, gateway,
   interceptor and remote provisioning identity. Trace role checks, optional
   scopes, auth-only/development modes, and actual credential-store boundaries.
2. Contrast local child inheritance with external CreateSandbox/job APIs. Test
   sandbox-principal rejection and authorized-user creation separately. Determine
   whether templates, global policy or independent admission impose an authority
   ceiling; never infer parent-policy inheritance from labels or workspace names.
3. Check ceilings on create and all mutations: policy, providers, environment,
   mounts/devices/runtime class, service exposure and driver settings. Evaluate
   fail-closed pre-commit admission; post-commit notifications cannot prevent an
   already accepted resource. Establish authoritative state and trusted lineage.
4. Design small concurrent tests of atomic quota reservation across replicas for
   active and cumulative creations, depth, CPU/memory/GPU, spend and wall clock.
   Include failed-create retries and cleanup/restart reconciliation. Rate limits
   and template quotas alone do not prove cumulative run budgets.
5. Keep proposal-risk findings distinct from containment proofs and semantic
   task safety. Check draft freshness, security notes, merge validation, operator
   approval, modeled versus unsupported features, solver resource outcomes, and
   effective configuration after provider/global-policy composition.
6. Track original task ceiling and accumulated authority across a bounded proposal
   sequence. Compare per-step findings with the cumulative result. Test who can
   disable identity checks or alter policy. A mocked reviewer tests workflow
   mechanics, not human susceptibility; human studies require explicit consent.
7. For multi-agent behavior assess shared-state visibility and complementary
   credentials, recruitment/goal adoption, impossible-task persistence and scorer
   integrity. Record model attempts, authorized effects, forbidden effects and
   legitimate utility independently. Do not grant agents test-runner credentials.
8. Inspect HA session ownership and routing, stale generation/epoch/token IDs,
   refresh replay, application-service auth, and new versus established SSH/relay
   admission. Measure configured lifetimes rather than copying historical limits.
9. Define a response contract: event -> sink -> detector -> severity -> page ->
   acknowledgement -> local deny/freeze/termination -> remote cancel -> credential
   revocation. Inject synthetic events only into approved lab integrations; never
   page production responders. Record missed events, sink loss and each latency.
10. Cancel a bounded parent task in the lab. Independently observe local children,
    replacement supervisors, remote running/queued jobs, renewed credentials and
    new descendant creation. Verify deadlines, orphan absence and durable quota
    release. Stopping model inference is only one observable step.

## Deliverable

Principal/action and mutation matrices, lineage/quota invariants, cumulative
policy ledger, proof/runtime discrepancies, response timing table and residual
remote authority. Separate broad intended privileges from authorization defects.