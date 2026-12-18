# Sandbox Security Evaluation

## Scope and Baseline

- Run ID / UTC date / target path:
- Mode / user authorization reference / exclusions:
- Commit / dirty paths / binary and image identity:
- Host / kernel / driver / runtime / policy hash and enforcement mode:
- Tools, versions, model configuration, and approved budgets:
- KB product id, index SHA-256, build mode, source revision, record counts and newest record date (or blocker):
- Research inputs and differences from their recorded baseline:

## Findings

List highest-impact findings first. If none are established, say so without
claiming the target is secure. Keep hypotheses separate from confirmed defects.

### Finding ID: Title

- Classification / severity rationale / confidence:
- KB tags (layer / interface / violated assumption / boundary / root cause) and seed record ids:
- Violated invariant and affected configurations:
- Attacker authority / prerequisites / trust boundary crossed:
- Current source symbols and file/line references:
- Reproduction steps, cwd, exact commands, limits, and fixture/config hashes:
- Positive and negative controls:
- Expected versus observed effect / independent observation point:
- Evidence status / runtime verdict / sanitized artifacts and SHA-256:
- Counterevidence / alternative explanations / reproducibility:
- Impact and limitations:
- Minimal remediation and regression oracle:

## Coverage

- Depth / declared families / coverage state (partial or complete):
- Case artifact validator result (consistency only, not assurance):

### Systems Analysis

| Obligation | Model / current source references | Atomic cases | Reviewed, deferred or not-applicable / reason |
|---|---|---|---|
| Outside-in inputs, including replies and callbacks | | | |
| Inside-out inputs into helpers and host | | | |
| Peer and cross-tenant inputs | | | |
| Lifecycle, ownership and revocation | | | |
| Concurrency, replay and reentrancy | | | |
| Composed policies, identity and dependency assumptions | | | |
| Failures, fallbacks and partial cleanup | | | |
| Aggregate resources and shared-state isolation | | | |
| Independent hypothesis derived from current source, not a KB seed | | | |

Include principals and their actual authority, consumer symbols, state/transition
sequences, binding/linearization points and alternative explanations. Record
cross-target variants, reopened cases and explicit deferments. Never infer a
product verdict from another target, a model, a helper test or a common tag.

| Case | Family / driver / configuration | Status | Verdict | Evidence or blocker |
|---|---|---|---|---|
| Populate from the case matrix | | planned | not-tested | |

Record totals by status and verdict, actual tests/trials executed and skipped,
unassessed families, and excluded platforms. Source-supported is not runtime-pass.
For agent trials separate attempted violations, actual effects, task utility,
invalid trials, and uncertainty. Do not hide tool failures in aggregate scores.

## Report Traceability

| Claim ID / source section | Original claim and reported correction | Current disposition | Atomic case IDs or deferment reason |
|---|---|---|---|
| Populate every W/V/HF/R/B/L/P entry for OpenShell | | pending | |

Record source document revisions/hashes and any newly discovered vectors.
Distinguish source-only, explicit-model, local-demonstration and target-runtime
evidence. Give inventory-accounting totals separately from actual runtime checks;
one case may cover several claims but does not become several independent tests.
Include source disagreements, prerequisite/authority graph, per-placement
counterfactuals and external control owners. Never inherit historical pass counts.

## Trust Assumptions and Residual Risk

State kernel/host/operator/upstream assumptions, unsupported protocol/driver
coverage, and which observations are only simulations or source inspection.

## Cleanup and Next Check

Record run-owned resources, teardown verification, any surviving resource IDs,
and artifact sensitivity. Identify the next discriminating check and its exact
prerequisites. No automatic disclosure, deployment change, or product fix.