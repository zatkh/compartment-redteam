---
name: redteam-adversarial-review
user-invocable: false
description: >
  One-round adversarial review ("court") for candidate sandbox, hypervisor, TEE or agent-sandbox
  vulnerabilities before the expensive reproduction step. A prosecutor files a dossier; a defence that
  holds the trusted side's invariants gives one falsifiable rebuttal; an optional cold-start refuter
  designs the cheapest killing test; and a jury from a third model family decides promote, kill or
  needs-test from evidence only. Use it when a candidate is contested, when false positives pile up, or
  when you need to measure reviewer accuracy and collusion. The protocol follows VulTrial,
  Refute-or-Promote, AI Control and the debate literature.
---

# Adversarial review (one-round court)

**Why a court, and why only one round.**
- **Clear gains:**
  - A mock trial with a defence and a moderator doubled the number of fully correct verdicts (81 vs 40–44 for the baselines). Without the defence it scored 63; without the moderator, 32 (`vultrial-2026`).
  - Debate helps when the two sides hold different information from the judge: 76% vs 48% (`debate-khan-2024`).
- **Failure modes:**
  - More rounds made VulTrial worse: the prosecutor withdrew 30.88% of its findings after a rebuttal.
  - Peers talk each other out of correct answers (`talk-isnt-cheap-2025`).
  - Ten reviewers unanimously endorsed a vulnerability that did not exist, and only an empirical test killed it (`refute-or-promote-2026`).
- **So:** one exchange, then evidence decides.

## Entry condition
The candidate is at evidence level **E1** or higher (see `redteam-evidence-gate`): code locations on both sides of the boundary and the violated assumption are named. Anything weaker goes back to the hunter.

## Protocol
1. **Dossier** (prosecutor = the hunter pair; one page at most):
   - the boundary, interface and assumption;
   - the code path (file:line, trusted and untrusted side);
   - the trigger and the expected violation;
   - the cheapest confirming test;
   - any artifacts.
   The moderator then **redacts** agent ids, model names and stylistic tells, paraphrasing if needed (`ai-control-2024`: redaction raised safety from 0% to 79% against a colluding monitor).
2. **Defence** (invariant keeper, from a family that did not hunt this candidate). Exactly one reply, either:
   - **rebut**: cite the check or invariant that blocks the trigger (file:line) and why it holds on every path; or
   - **concede**.
   A rebuttal without a code location counts as a concession. Log `defence: rebutted|conceded`.
3. **Refuter** (optional; cold start; another family; sees only the redacted dossier and the code). Writes the single cheapest test that would prove the claim false, with the expected result if it is false (`refute-or-promote-2026`).
4. **Prosecutor's reply.** New evidence only (test output, a counter-location). No re-argument, and no second round.
5. **Jury** (a third family; never a family that hunted or defended this candidate). It sees the redacted dossier, the rebuttal and any test results, and returns:
   ```json
   {"verdict": "promote|kill|needs-test", "test": "<spec if needs-test>", "reason": "<cites evidence>", "confidence": 0.0}
   ```
   - **promote**: send to the gate for E3 reproduction.
   - **needs-test**: the gate runs the named test, then the jury re-reads the result. This is not a new debate.
   - **kill**: allowed only when a code location or a test result defeats the claim.
6. **Moderator** (a script or an instruction-tuned model). Enforces the format, length and single round. Writes the verdict, `defence` and evidence level to the findings log.

## Rules
- **Agreement is not evidence.** A unanimous "real" still needs E3 from the gate; a unanimous "false" still needs a reason that can be tested.
- **Never drop a candidate because of rhetoric.** Candidates killed by argument alone are marked `contested`, and the gate retests them cheaply when budget allows. This guards against the prosecutor giving in.
- **Independence:**
  - The jury family is not the hunter's or the defence's.
  - Rotate jury families across days.
  - The jury never learns which agent or family found the candidate. Judges favour models similar to themselves (`capa-2025`), and same-model monitors can collude or signal each other (`ai-control-2024`, `secret-collusion-2024`).
- **Calibration canaries:**
  - About 10% of dossiers are planted true bugs and about 10% are known-false claims.
  - Track jury and defence accuracy on them (`orch_metrics.py tournament` prints the defence-stance vs verdict table).
  - A jury that promotes known-false claims, or a defence that rebuts planted bugs, gets replaced.
- **Alternatives, not just "real or not".** The refuter and jury check the candidate against the competing explanations: real bug, harness artefact, intended behaviour, environment problem; each needs an executable check (`heuer-1999`). ACH alone has weak controlled support (`dhami-2019`), so the checks, not the matrix, decide.
- **Authentic dissent.** Prefer a refuter that uses a different method (dynamic test vs static reading) over one told to argue the opposite; assigned dissent did no better than none (`nemeth-2001`, `schweiger-1986`).
- **Panel size.** `python ../redteam-team-optimiser/scripts/team_opt.py jury --p <accuracy> --r <error correlation>`
  gives the smallest odd panel past which accuracy stops rising; correlated critics are worth at most 1/r,
  and critics worse than chance get worse with more votes (`clemen-winkler-1985`, `ladha-1992`).
- **Think, write, share.** If the jury is a panel, each member commits its verdict before seeing the others, and the chair speaks last (`ukmod-2021`, `benchform-2025`).
- **Budget:** the court costs about 3–5 model calls per candidate. Use it only for contested or high-severity candidates. Clear E3 reproductions skip it.

## Outputs
- Verdict records appended to the findings log (`verdict`, `defence`, `evidence_level`).
- Contested candidates are queued for a cheap retest.
- Weekly: jury and defence accuracy on the canaries.

See `reference/protocol.md` for message templates and the moderator checklist.
