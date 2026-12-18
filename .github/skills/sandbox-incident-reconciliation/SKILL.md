---
name: sandbox-incident-reconciliation
description: "Use for Hugging Face incident analysis, W/V claim reconciliation, historical attack-chain mapping, report contradictions, counterfactual sandbox prevention, and complete coverage accounting."
user-invocable: false
---

# Incident Reconciliation

For OpenShell load the [full scope register](../../../targets/openshell-attack-vectors.md)
and its four source documents. This workflow applies to all report-derived claims,
including ones an earlier audit corrected or excluded from its practical ranking.

## Procedure

1. Record each document's date, revision and hash, its code baseline and evidence
   vocabulary. Read the actual relevant sections, not just an attachment summary.
   Preserve original W/V/B/L/P IDs; R and HF IDs are local scope identifiers.
2. Instantiate a claim_coverage entry for every inventory row. Give each source
   section, original claim, reported correction, candidate case IDs, scope state,
   and source disposition. Split compound assertions before closing coverage.
   Reconcile newly added document sections against the inventory on later runs.
3. Maintain an attributed source register. A report's [V] label is a historical
   assertion, not verification you performed. Obtain primary evidence where
   needed and permitted. If a referenced local PDF exists, verify its hash and
   page references; an absent PDF, inaccessible page, or unavailable raw dataset
   stays unavailable. Do not install a PDF parser or execute extracted code implicitly.
4. Build a transition graph with actor, date range, prerequisites, input surface,
   deciding service, gained authority, observed consequence and source confidence.
   Keep June refresh/plugin activity, July worker entry, later deserialization or
   research-cluster escalation, and September DNS activity distinct. Preserve
   disagreements about timestamps, motivation, counts and tool-log integrity.
5. Revalidate implementation claims at the current checkout. Keep original claim,
   audit correction, current code and runtime observation as four separate fields.
   Do not choose whichever document supports a preferred conclusion.
6. Evaluate each transition under explicitly defined placement/configuration:
   agent only, supporting service confined, worker confined, container, or VM.
   For A/B/C-style profiles record effective rules and missing assumptions; do
   not inherit the technical report's pass/blocked verdicts or invented proof runs.
7. Identify indispensable edges and independent alternatives. One blocked edge
   can interrupt a specified route, not every possible route. Avoid assuming a
   kernel escape is necessary for public application access or that offline
   mirrors eliminate internal privilege and shared-state risk.
8. Use P1-P8 only as illustrations of their declared model/local properties.
   Read both runner and embedded Markdown before authorized execution. Record
   execution_type as explicit-model or local-demonstration, not target-runtime.
9. Report each transition as blocked-under-stated-conditions, unaffected,
   conditional, or unknown, with its observation requirements. Distinguish
   inventory accounting from runtime validation and confirmed vulnerabilities.

## Deliverable

Source register, claim/correction ledger, transition graph, per-placement
counterfactual, and unresolved evidence requests. Preserve failed cloud/database
attempts and unobserved poisoned-artifact consumption as limits, not successes.
Never conclude either complete incident prevention or complete sandbox failure
without the deployment, indispensable transition evidence, and relevant tests.