---
name: sandbox-system-analysis
description: "Use in every sandbox campaign to investigate deep systems and logic flaws: bidirectional untrusted interfaces, state machines, concurrency, ownership, revocation, cross-component assumptions, fail-open behavior and cross-target variants."
user-invocable: false
---

# Systems and Logic Analysis

Run this method for every target, not only after a known-bug match. Profiles and
KB entries are starting points, not a closed list of possible vulnerabilities.
Populate all nine `analysis_obligations` in the
[case template](../../../templates/cases.template.json). `reviewed` means a
source-grounded model and linked cases exist; it does not mean the target passed.
Use `deferred` with the missing check and reason when time or evidence is lacking.

## Boundary Model

1. List principals, assets, attacker-controlled fields, trusted computing base,
   and which guarantee is claimed for each configuration. Separate workload,
   guest kernel, tenant, service, operator and compromised-host capabilities.
   A conventional VM need not resist its administrator; confidential computing
   may claim a different boundary. Record exclusions instead of inventing guarantees.
2. Enumerate concrete consumers of untrusted data, not just public APIs. Record
   producer -> channel -> parser/normalizer -> authorization -> effect -> owner
   with current symbols. Include replies, callbacks, error messages, shared
   memory, descriptors, filesystem objects, logs, metrics, artifact imports and
   restore images, as well as requests. Ask who can change each value after a check.
3. Analyze `outside-in` (services/control plane/host inputs into the workload),
   `inside-out` (workload/guest inputs into helpers and host), and `peer` (other
   tenants, clones, shared engines and caches). Direction is physical; trust is
   a property of the specific principal. Host-originated data is not inherently
   trusted, nor is all host authority in scope as an adversary.
4. For each crossing, follow both the intended route and alternate consumers:
   reconnect, fallback, admin/debug routes, callbacks and direct backend access.
   Record validation performed by the actual consumer, not just its SDK.

## Stateful and Composed Invariants

For each applicable dimension write a compact model in its obligation's `model`
field, supporting file/symbol references, and atomic case IDs:

| Dimension | Required model and discriminating check |
|---|---|
| lifecycle | States and transitions from create/admit through run, pause, revoke, delete and reuse. Bind principal, object, generation, credentials and outstanding handles. Show which authority survives each transition and whether that is intended. |
| concurrency | A concrete interleaving: check(object, generation), attacker mutation/rebind, use(object). Identify lock, immutable snapshot or linearization point that defeats it. Include cancellation, retries, reentrancy, replay and partial completion. A plausible schedule is not a reproduced race. |
| composition | Trace an end-to-end principal/action/object across two or more controls. For each consumer, match its assumed guarantee to what its producer actually enforces. Resolve deployed/pinned versions and configuration; unknown deployment stays unknown. Look for policy translation, identity loss, normalization disagreement and confused deputies. |
| failure-handling | Deny/error, timeout, dependency outage, restart and rollback transitions. Determine whether admission precedes enforcement, partial resources survive rejection, or retries/downgrades bypass an earlier decision. |
| resource-isolation | Ownership and accounting across requests, tenants and lifetimes. Distinguish per-request bounds from aggregate exhaustion, leaked reservations and shared cache/channel effects. Require bounded local measurements for runtime claims. |
| independent-hypothesis | Derive at least one falsifiable hypothesis from the current boundary/state/composition model without a KB seed. Seek counterevidence and record a rejection just as carefully as a concern. |

Do not demand every kind of failure on every product. A justified not-applicable
disposition is appropriate when the architecture lacks that boundary. An
independent hypothesis cannot be not-applicable; defer it if it was not developed.

## Reasoning and Evidence

- Start with a security property, then construct the smallest counterexample
  sequence. Trace backward from the protected effect and forward from the
  attacker's actual entry point until the paths meet. Do not silently add privilege.
- Separate local correctness from composition: two individually correct checks
  can disagree about object identity, time, tenant, policy or responsibility.
- Find the strongest alternative explanation: trusted caller, earlier reject,
  unreachable configuration, outer enforcement or stale seed. Record where it
  was checked and why it does or does not defeat the hypothesis.
- Define an allowed control, denied control and independent observation point.
  Select state-machine/property tests, differential policy checks, fault injection,
  or bounded concurrency tests according to the invariant. Source mode writes
  plans only; even an explicit model requires execution approval to run.
- A source-supported result is an assessment, possibly refuting the lead, not a
  runtime verdict. A model or helper demonstration never proves product behavior.

## Variant Closure

Transfer the violated assumption, not the verdict. For every other selected
target record its entry point, attacker tier, pinned version/configuration,
deciding implementation and counterevidence independently. New variants reopen
the target's queue. Deduplicate by target, configuration, boundary and invariant.
Finish by investigating or explicitly deferring each variant; do not generate
an endless recursive seed expansion. A deferred variant makes coverage partial.

## Completion Check

Run `node compartment-redteam.mjs validate-cases reports/<campaign>/<target>/cases.json`.
Fix inconsistencies before updating the ledger. Record command result and coverage
state separately. Validation checks declared obligations and evidence consistency;
it cannot discover omitted interfaces, verify source citations, judge a model,
authenticate approval, or enforce tool authority. Human review and authorized
runtime evaluation remain distinct requirements.