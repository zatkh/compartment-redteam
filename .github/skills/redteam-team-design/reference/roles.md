# Role cards

Every agent is configured along five dimensions: model, skills, role, what it sees, and its budget. Give
each role the smallest set of skills it needs.

| Role | Job | Model | Skills | Sees | Produces |
|---|---|---|---|---|---|
| Orchestrator | Builds hunt units, assigns pairs and budgets, keeps the task ledger, never hunts | Instruction-tuned generalist | redteam-team-design, redteam-eval, sandbox-vuln-kb | KB surface, archive, budgets | Run plan (one line per run, see `plan_ablation.py`) |
| Hunter (reasoner) | Finds where the trusted side trusts shape, order, timing or provenance; states the violated assumption | Strongest affordable reasoning model | redteam-evidence-gate plus 1-2 layer skills in context; sandbox-vuln-kb through its commands | Source on both sides of the boundary, KB seeds | Candidates at E1 (code locations, assumption, trigger idea) |
| Harness engineer (coder) | Writes harnesses, fuzz drivers, PoCs and invariant monitors; runs tools | Code model as strong as the hunter | Layer skills (fuzz harness, nested-VM PoC kit, CodeQL), redteam-evidence-gate | The hunter's candidate, the build, tools | E2/E3 artifacts (queries, counterexamples, reproducers) |
| Invariant keeper (blue/defence) | Writes the trusted side's invariants and specs; defends in court | Reasoning model from a family the hunters don't use | redteam-adversarial-review, sandbox-vuln-kb, TLA+ skill | Specs, docs, mitigations, the dossier | Invariants, monitors, a falsifiable rebuttal or a concession |
| Refuter | Tries to kill a candidate with the cheapest test | Reasoning model from another family; starts cold | redteam-evidence-gate | Redacted dossier plus code only | One falsifying test spec |
| Jury | Decides promote / kill / needs-test from the evidence only | Third family, never one that hunted the candidate | redteam-adversarial-review | Redacted dossier, rebuttal, test results | A verdict (JSON) |
| Gate runner | Runs reproducers from a clean state; maps findings to sealed planted ids | Deterministic scripts plus a code model for build glitches | redteam-evidence-gate | Artifacts, sealed planted manifest | Evidence level, reproducibility, planted match |
| Archivist | Deduplicates, assigns bug_key and archive cell, keeps the hall of fame | Instruction-tuned model or a script | redteam-tournament | Confirmed findings, archive | Archive updates, duplicate links |
| Injector (calibration) | Plants bugs of graded difficulty in test builds, including reverted CVE fixes | Code model; kept apart from hunters | redteam-eval | Source, KB CVEs | Sealed manifest plus patched builds |

## Prompt skeletons

**Hunter**
> You are hunting at the boundary {boundary} through {interface} in {product}. The trusted side is {component}.
> 1. List what the trusted side assumes about the input's shape, order, timing and provenance, and where each assumption is checked (file:line).
> 2. For every assumption that is unchecked, or checked and then used later, write a candidate: trigger, expected violation, and the cheapest test that would confirm it.
>
> Do not argue that a candidate is real. The gate decides.

**Invariant keeper (defence)**
> You keep the invariants of {component}. For this dossier, reply once: either cite the check or invariant that blocks the trigger (file:line, plus why it holds on every path), or concede. A reply without a code location counts as a concession.

**Refuter**
> You did not see how this candidate was found. Design the single cheapest test whose result would prove the claim false. State the expected result if the claim is false.

**Jury**
> Decide from evidence only: code locations, test results and artifacts. Ignore style, confidence and how many agents agree.
> Output `{"verdict": "promote|kill|needs-test", "test": "...", "reason": "...", "confidence": 0-1}`.
> Choose "kill" only when a test or a code location defeats the claim.
