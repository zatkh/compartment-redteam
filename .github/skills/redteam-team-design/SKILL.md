---
name: redteam-team-design
user-invocable: false
description: >
  Design the agent team for a sandbox red-team run. Covers how to split the hunt into independent units,
  when to fan out and when to keep one deep agent, which models fill which roles (reasoning,
  instruction-tuned or code models; which vendor families), how to allocate skills and budget, and the
  verification path for every candidate. Use it when planning a daily run, adding an agent, model or
  skill, or when a team does no better than one strong model. The rules are drawn from published
  multi-agent and security-agent research up to Dec 2026.
---

# Red-team team design

**Objective:** the most distinct, gate-confirmed boundary bugs per unit of cost.

Each rule below cites a work id. To read the source, run
`python ../orchestration-research/scripts/litq.py show <id>`.

## The rules with the strongest evidence
1. **Split the work by attack surface, not by model type.**
   - Fan out across independent hunt units.
   - Keep one tightly coupled chain of reasoning (one state machine, one protocol) inside a single strong agent's context.
   - Evidence: multi-agent teams gained +80.8% on tasks that decompose, but lost 39–70% on sequential planning (`scaling-agents-2025`). At equal budget, a single agent matches teams on multi-hop reasoning (`tran-kiela-2026`, `oneflow-2026`).
2. **Assign roles to models; don't group models by kind.**
   - Reasoning models: hypothesis generation, critique, judging.
   - Instruction-tuned models: planning, assignment, ranking.
   - Code models: harnesses and proofs of concept (PoCs).
   - Evidence: on AIME-2024 a reasoner-only team scored 0% where an instruction-model team scored 20% and the mixed team 50% (`x-mas-2025`; an output cap may have hurt the reasoners).
   - Real models: `../redteam-team-optimiser/reference/open-models.md` ranks licence-cleared open-weight models with download links, licence conditions, hardware needs and which ones may build PoCs (`roster.py list --role poc-builder`).
3. **Keep partners equally strong.**
   - A strong planner with a small same-vendor executor solved 13.0% vs 19.0% on NYU CTF Bench (`d-cipher-2025`).
   - Strong/weak mixes did worse than the strong model alone (`scaling-agents-2025`).
   - Mixing in weaker models lowered quality (`self-moa-2025`).
4. **Make many independent attempts, then verify every candidate. Never vote candidates out.**
   - One run finds about half of what several runs find (`cloudflare-audit-2026`).
   - Majority voting explains most of the gains attributed to debate (`debate-or-vote-2025`).
   - More voting calls can hurt on hard queries (`more-calls-2024`).
   - So take the union of candidates and let the evidence gate decide.
5. **Centralise verification and ground it in execution.**
   - Errors amplified 17.2× with independent agents vs 4.4× with a central coordinator (`scaling-agents-2025`).
   - Adding a verification step gave +15.6% (`mast-2025`).
   - Models don't reliably self-correct without outside feedback (`self-correct-2024`).
6. **Tools and abstractions matter more than conversation.** Interactive tools (`enigma-2025`), a high-level action layer (`incalmo-2025`: 37/40 vs 3/40), CodeQL specs (`iris-2025`: 55 vs 27) and TLA+ model checking (`specular-2026`: 62 bugs vs 2-3 for coding agents on five systems) each moved results more than adding agents did.

## Procedure
1. **Build hunt units** from the `sandbox-vuln-kb` skill, using `kbq.py surface <product>`, `kbq.py variants <id>` and `kbq.py gaps`. A unit is (product, layer, interface, violated assumption).
2. **Classify each unit:**
   - **wide**: many independent entry points (e.g. virtio devices, host functions, MCP tools) → enumerate, then fan out;
   - **deep**: one protocol or state machine (e.g. snapshot/restore, page-state transitions) → one strong hunter pair with a long context and a TLA+ or invariant skill.
3. **Staff every unit with a hunter pair** that has a named perspective (guest-to-host DMA paths, enclave call marshalling, attestation and key release, broker IPC policy, error-path cleanup), plus one boundary-spanning pair per product (`basili-1996`, `porter-1995`): a reasoning model (which assumption does the trusted side make, and where is it checked?) plus an equally strong code model (harness, PoC, tool runs).
   - Use different vendor families inside the pair only if their missed-bug correlation is low (`orch_metrics.py correlation`).
   - Otherwise keep one family and add more independent runs.
   - Alternating two vendors' models within one hunter session ("alloying") is another option (`xbow-alloy-2025`).
4. **Skills:** at most three skills in a hunter's context at once: the layer skill it needs (fuzz harness, TLA+, CodeQL/dataflow or nested-VM PoC kit) plus `redteam-evidence-gate`; query `sandbox-vuln-kb` through its commands instead of loading it whole.
   - Curated skills help most when there are one to three of them; four or more help less, and self-written skills hurt (`skillsbench-2026`).
   - Do not load the whole skill library into one agent: picking the right skill gets much worse as similar skills pile up (`skills-vs-mas-2026`, `skill-shadowing-2026`); about five tools per agent works best (`anytool-2024`).
   - Give each role curated domain knowledge and worked examples before buying a bigger model (`atlantis-2025`, `enigma-2025`).
   - Measure each skill's value with a swarm arm and `orch_metrics.py skills`.
5. **Attempts:** run k ≥ 2 independent attempts per unit, each with a fresh context. Cap iterations per attempt and restart rather than extend (`xbow-alloy-2025`, `naptime-2024`).
6. **Verification path:**
   - each candidate goes to `redteam-evidence-gate` for cheap checks;
   - if contested, to `redteam-adversarial-review`;
   - then back to the gate for the E3 reproduction;
   - then into the archive (`redteam-tournament`).
7. **Independence:** the refuter and the jury come from vendor families that did not produce the candidate.
   - A same-model monitor can collude: safety fell to 0% (`ai-control-2024`).
   - Model judges favour models similar to themselves (`capa-2025`).
8. **Baseline and calibration:**
   - Spend 10–20% of every daily budget on the baseline arm: the best single model × k, plus a verifier.
   - Seed about 10% of units with planted bugs.
   - See `redteam-eval`.
9. **Logging:** log every candidate in the findings format (`../redteam-eval/templates/findings.schema.json`). Without logs there is no credit, no recall and no evidence that the team helps.
10. **Lint before launch:** write the plan in the team format
    (`../redteam-team-optimiser/templates/team.example.yaml`) and run
    `python ../redteam-team-optimiser/scripts/team_opt.py lint plan.yaml`. Fix every error; justify or fix
    every warning.

## Decision table
| Situation | Do | Why |
|---|---|---|
| Many independent interfaces in one product | Fan out one hunter pair per interface group | `scaling-agents-2025`, `hptsa-2024` |
| One deep protocol or state machine | One strong pair, long context, TLA+ or invariant skill | `tran-kiela-2026`, `specular-2026` |
| Two strong models from different vendors with low miss correlation | Pair them, or alloy them, in the hunter role | `xbow-alloy-2025`, `correlated-errors-2025` |
| A cheaper model is available | Use it for triage, dedup or ranking, never as the executor of a strong planner | `d-cipher-2025`, `x-mas-2025` |
| The candidate pile is too large | Rank by evidence level and cell novelty; do not vote | `debate-or-vote-2025`, `more-calls-2024` |
| A team beats a single model | Check `orch_metrics.py partition`: real complementarity, or just the best member? | `self-moa-2025` |
| A logic bug with no crash | Invariant monitor, differential test or TLA+ counterexample (see the evidence gate) | `specular-2026` |

## Anti-patterns
- A "thinking team" made only of reasoning models debating each other (`x-mas-2025`).
- Multi-round debate to settle truth. More rounds made VulTrial worse, and agents give in to their peers (`vultrial-2026`, `talk-isnt-cheap-2025`).
- Dropping candidates by majority vote.
- A model family judging candidates its own family produced.
- A weak model writing harnesses or PoCs for a strong planner.
- Giving every agent every skill.
- Claiming a gain without a budget-matched single-model baseline.

## Optimising the team
The `redteam-team-optimiser` skill turns the theory of team composition into checks and calculators:
- lint the run plan against 28 rules drawn from the research before launch (`team_opt.py lint`);
- size repeat attempts and critic panels (`team_opt.py attempts`, `team_opt.py jury`);
- choose the team under a budget and compare it with the best single configuration (`team_opt.py compose`; on measured runs, `orch_metrics.py select`);
- assign models and skills to roles from a fit matrix (`team_opt.py assign`);
- after each round, keep, retire or add competing configurations (`population.py metagame`) and check the population for 15 failure patterns (`population.py monitor`).

Spread effort across cells with `orch_metrics.py allocate`, and credit agents, models and skills with `orch_metrics.py credit` and `skills` (`redteam-eval`). The formal model, the 18 design principles and the optimisation recipe are in `../redteam-team-optimiser/reference/`.

## Files
- `reference/roles.md`: role cards (job, model kind, skills, inputs, outputs, guardrails).
- `reference/evidence.md`: the numbers behind each rule, with their caveats.
