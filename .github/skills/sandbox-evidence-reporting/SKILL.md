---
name: sandbox-evidence-reporting
description: "Use to report sandbox security findings with reproducible evidence, severity and confidence, coverage gaps, counterevidence, cleanup status, and regression criteria."
user-invocable: false
---

# Evidence and Reporting

Use [report template](../../../templates/report.template.md) and
[case template](../../../templates/cases.template.json). Create a unique run
directory; never overwrite research, earlier findings, or product source.

## Evidence Vocabulary

Keep status and verdict separate. Status is one of planned, source-supported,
reproduced, blocked, inconclusive, or not-applicable. Verdict is not-tested,
pass, fail, or inconclusive. A source-supported case always has not-tested
as its runtime verdict. Reproduced means a real execution, not necessarily a
failure: a reproduced denial can pass its invariant.

Record execution_type independently: source-only, explicit-model,
local-demonstration, or target-runtime. Reproducing a toy decision model or a
loopback wrapper does not demonstrate product enforcement. Preserve source
disposition and any prior report correction separately from execution results.

## Procedure

1. Record scope/authorization, commit and dirty state, binary/image/config
   identity, platform/driver/kernel, tools/models, timestamps, and environment
   limitations. Record policy enforcement mode and attacker authority explicitly.
2. Give every case an ID and retain positive/negative controls, exact commands,
   cwd, deadlines, selected/executed/skipped counts, observation point, and
   artifacts. Relative evidence paths must resolve inside the run directory.
3. Hash sanitized fixtures, configurations, and captured evidence with SHA-256.
   Exclude secrets from commands and logs. Do not store a real token or its hash
   as a substitute for redaction; use synthetic markers. Do not upload artifacts.
4. Support implementation claims with current source symbols and file/line
   references and SHA-256 of cited files. Recheck hashes before resuming or
   finalizing; HEAD and dirty path names do not identify modified contents.
   Support runtime claims with observed effects. External advisories
   and vendor statements need their own source/date and applicability checks.
5. Classify each concern as implementation defect, configuration hazard,
   documented limitation, coverage gap, or hypothesis. Include the strongest
   counterevidence and why it does or does not resolve the concern.
   Also tag it with the [knowledge base](../sandbox-vuln-kb/SKILL.md) taxonomy
   (`layer`, `interface`, `violated_assumption`, `boundary`, `root_cause`) using
   only values from `kbq.py vocab`, and list the seed record ids it varies.
   Keep hunts and unreported findings out of tracked files and out of the
   public KB; they stay in the run directory or the KB's private overlay.
6. Rate severity from demonstrated impact, reachability, prerequisites, and scope;
   report confidence separately. Use a CVSS vector only with justified metrics.
   A trusted operator's intended authority is not a workload privilege escalation.
7. Count each status/verdict and list untested families/platforms. Report test
   failures, flaky outcomes, skipped checks, and exhausted budgets. No security
   score without a declared denominator and weighting; no "fully secure" claim.
   For report-derived scopes maintain claim_coverage for every inventory ID.
   Each entry needs source section, original claim, correction, current evidence,
   source disposition, linked atomic cases or a reasoned deferment. Split compound
   claims. Include corrected, external, historical and excluded candidates; they
   must not disappear or be counted as passed. Account for document deltas too.
8. Specify minimal remediation and an executable regression oracle. Do not fix
   product code or file a public issue as a side effect of reporting.
9. Record cleanup completion, remaining resources, and blockers. End with the
   smallest next check needed to resolve the highest-impact uncertainty.

## Completion Gate

Use schema version 3 and run `node compartment-redteam.mjs validate-cases <cases.json>`.
Record its result, depth and coverage state. The validator checks declared
families, nine systems-analysis obligations and evidence consistency; it does
not verify citation truth, discover omitted families, or authenticate approval.
Unresolved cross-target variants reopen coverage. An ended campaign can have
partial coverage; do not describe it as a completed deep review.

Every in-scope family and report-derived claim has a disposition; every fail has evidence or is explicitly
unverified; every runtime verdict has valid controls; no skipped test is counted
as passed; no secrets remain in deliverables; cleanup is accounted for. This is
a bounded assessment, not a deployment certificate or exhaustive audit.