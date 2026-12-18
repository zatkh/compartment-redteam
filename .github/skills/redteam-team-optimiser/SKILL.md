---
name: redteam-team-optimiser
user-invocable: false
description: >
  Optimise who is on a multi-agent red team and how they work together, using results from game theory,
  combinatorial optimisation, social choice, search theory, co-evolution, organisation science and group
  psychology. An agent is a configuration of model x skills x role x information view x budget. Use it to
  check a run plan against 28 rules drawn from the research before launch, decide how many repeat attempts and
  critics are worth paying for, choose the team under a budget with approximation guarantees, assign
  models and skills to roles, decide which competing red or blue configurations to keep, retire or add,
  and watch a running population for 15 known failure patterns (cycling, forgetting, clones, free riders,
  verifier gaming, conformity, common-mode misses). Includes a ranked roster of licence-cleared open-weight
  models with download links for staffing runs and experiments. Works with redteam-team-design,
  redteam-eval and redteam-tournament; every rule cites the orchestration-research evidence base.
---

# Red-team team optimiser

**Objective.** Maximise J(B): the expected severity-weighted number of distinct, gate-confirmed (E3)
boundary bugs at budget B. "Bugs per unit cost" is the slope of J(B); stop spending where the slope
times the value of one bug falls below one.

Every rule cites a work id; read the source with
`python ../orchestration-research/scripts/litq.py show <id>`. *Derived* marks a result that follows from
the cited maths under the stated assumptions; it is not a measurement on bug hunting. Thresholds are
starting heuristics: tune them on your own logs.

## When to use it
| Moment | Decision | Command |
|---|---|---|
| Writing a run plan | Does the plan break any evidence-based rule? | `team_opt.py lint plan.yaml` |
| Repeating one configuration | How many independent attempts pay before diversifying? | `team_opt.py attempts` |
| Sizing a critic panel or jury | Smallest odd panel past which accuracy stops rising | `team_opt.py jury` |
| Choosing the team under a budget | Which configurations, how many copies; does it beat the best single one? | `team_opt.py compose pool.yaml` |
| Staffing roles | Which model in which role, with which skills | `team_opt.py assign fit.yaml` |
| Choosing real models | Which licence-cleared open-weight models fit the roles, the hardware and the licence limits? | `roster.py rank \| list \| fit \| pool` |
| After a red-vs-blue round | Which configurations to keep, retire or add | `population.py metagame game.json` |
| Every round | Is the population healthy? | `population.py monitor findings.jsonl --runs runs.jsonl` |
| Spreading effort over cells | Where to spend the next unit of effort | `../redteam-eval/scripts/orch_metrics.py allocate` |

Scripts live in `scripts/`; run them with `python`. Python 3.10+, standard library (PyYAML for YAML input).

## What the theory says
1. **Coverage has diminishing returns** (*derived*). If hunters work in isolation until they submit and
   the gate decides each report, J is a weighted coverage function: submodular whatever the correlation
   between agents. Cost-ratio greedy with partial enumeration then reaches at least 1 - 1/e of the best
   team, and nothing efficient does better in general (`nemhauser-1978`, `khuller-1999`, `sviridenko-2004`).
2. **A team never wins on bugs per cost alone** (*derived*): J(T)/cost(T) is at most the best member's
   ratio. A team must win on total bugs at the budget, on role complementarity inside a pipeline, or
   because one configuration's yield flattens (`harshaw-2019`, `tran-kiela-2026`, `monkeys-2024`).
3. **Repeats flatten because some bugs are hard for everyone.** With per-bug detection Q ~ Beta(mean q,
   correlation rho), recall after k attempts is 1 - E[(1 - Q)^k]; a heavy left tail turns fast per-bug
   gains into slow aggregate gains (`monkeys-power-2025`). Diversify once the next repeat's gain per cost
   falls below another configuration's.
4. **Critics are worth less than their number.** n critics with error correlation r are worth
   n / (1 + (n - 1) r), never more than 1/r. Weight votes by ln(p / (1 - p)). Critics right less than
   half the time make majority decisions worse as you add them (`clemen-winkler-1985`,
   `nitzan-paroush-1982`, `ladha-1992`, `more-calls-2024`).
5. **Pipelines are the unit when roles complement each other** (hunter, PoC builder, verifier): build each
   pipeline to cover a cell's skills, choose pipelines greedily under role quotas, and assign models to
   roles from a measured fit matrix (`shehory-kraus-1998`, `calinescu-2011`, `kuhn-1955`).
6. **Credit is exact and cheap.** In a coverage game each finder of bug u gets w_u / (number of finders),
   the Shapley value (`shapley-1953`).
7. **Rank and select competitors by equilibrium, not averages.** Nash averaging ignores clones; a new
   configuration is worth adding only if it beats the current game value (`nash-averaging-2018`,
   `psro-2017`).

Proofs, assumptions and formulas: `reference/theory.md`.

## Procedure
### Before a run
1. **Write the plan** in the team format (`templates/team.example.yaml`; fields in
   `reference/formats.md`). Units are `sandbox-vuln-kb` cells (layer | interface | violated assumption)
   with a prior and a severity value.
2. **Lint it:** `python scripts/team_opt.py lint plan.yaml`. Fix every error; a warning needs a fix or a
   written reason in the plan. Rule texts and sources: `reference/lint-rules.md`.
3. **Size the repeats:** `team_opt.py attempts --q <recall per attempt> --rho <correlation> --cost-per-attempt <c>`,
   or `--findings --runs --config` once logs exist. Keep at least two independent attempts per unit.
4. **Size the panel:** `team_opt.py jury --p <critic accuracy> --r <error correlation>`. Use the
   recommended odd n, drawn from at least two families that did not produce the candidate.
5. **Compose** (when you have solo profiles of candidate configurations):
   `team_opt.py compose pool.yaml --enumerate 3`. `roster.py pool --out pool.yaml` starts a pool from the
   open-model roster; its detection values are priors until you measure them. Take the composed team only if its J beats the best
   single configuration at the same budget; otherwise run that configuration k times plus cheap
   diversity.
6. **Staff roles:** `team_opt.py assign fit.yaml`. Producers stay within one tier of each other;
   reviewers come from families that produce nothing in the run. `roster.py fit --out fit.yaml` writes a
   starting fit file for the ten roster picks; models whose use policy bans malicious code get no
   `poc-builder` entry.
7. **Spread effort** over cells with `orch_metrics.py allocate` (redteam-eval).

### After each round
8. **Meta-game:** build the round's red x blue success matrix and run `population.py metagame`. Keep
   configurations in the equilibrium support, retire those with zero weight for two rounds, and add a
   new one only if its payoff against the equilibrium beats the game value.
9. **Monitor:** `population.py monitor findings.jsonl --runs runs.jsonl --votes votes.jsonl --games games.jsonl`.
   Add `--cheap-configs <baseline configurations>` so trivial bugs can be spotted, and `--fail-on-alarm`
   when a scheduler runs it. For each ALARM apply the remedy in `reference/pathologies.md` before the
   next round.

### Weekly
10. Refit detection rates, correlation and credit from the logs (`attempts --findings`,
    `orch_metrics.py correlation | partition | credit | panel`), update the pool and fit files, and
    re-run compose and assign.
11. When an open question blocks a decision, run the matching experiment in `reference/experiments.md`.

## Open-weight models (roster, 2026-12-06)
`templates/open-models.yaml` ranks 19 usable (cleared or conditionally cleared) general open-weight models on public evidence
(capability, security, cost, licence) and picks ten from eight families. Details, scores, companions
(Inkling 2 Mini, Qwen3.8-27B, gpt-oss-120b, Apex Flash-1, gpt-oss-safeguard-20b), excluded models and
the method: `reference/open-models.md`.

| # | Model | Maker | Total / active (B) | Licence | Download |
|---|---|---|---|---|---|
| 1 | DeepSeek-V4.1-Flash-1017 | DeepSeek | 763 / 16 | ✅ MIT | [weights](https://huggingface.co/deepseek-ai/DeepSeek-V4.1-Flash-1017) |
| 2 | Amazon Ergo 1.0 | Amazon (Frontier Model Research) | 1100 / 55 | ⚠️ Amazon Ergo Open-Weights License | [weights](https://huggingface.co/Amazon-FMR/Ergo) · [licence](https://huggingface.co/Amazon-FMR/Ergo/blob/main/LICENSE.md) |
| 3 | Inkling 2 Small | Thinking Machines Lab | 594 / 17 | ✅ (use policy) Apache-2.0 plus Model Acceptable Use Policy | [weights](https://huggingface.co/thinkingmachines/Inkling-2-Small) · [licence](https://thinkingmachines.ai/model-acceptable-use-policy/) |
| 4 | GLM-5.3-Flash | Z.ai (Zhipu) | 320 / 18 | ✅ MIT | [weights](https://huggingface.co/zai-org/GLM-5.3-Flash) |
| 5 | GLM-5.3 | Z.ai (Zhipu) | 753 / 40 | ⚠️ GLM-5.3 Licence (MIT plus a clause) | [weights](https://huggingface.co/zai-org/GLM-5.3) · [licence](https://huggingface.co/zai-org/GLM-5.3/blob/main/LICENSE) |
| 6 | MiMo-V2.6-Flash-RL | Xiaomi | 309 / 15 | ✅ MIT | [weights](https://huggingface.co/XiaomiMiMo/MiMo-V2.6-Flash-RL) |
| 7 | MiniMax-M3.1-Flash | MiniMax | 428 / 23 | ⚠️ MiniMax Community License | [weights](https://huggingface.co/MiniMaxAI/MiniMax-M3.1-Flash) · [licence](https://huggingface.co/MiniMaxAI/MiniMax-M3.1-Flash/blob/main/LICENSE) |
| 8 | Hy4-preview | Tencent | 770 / 49 | ✅ Apache-2.0 | [weights](https://huggingface.co/tencent/Hy4-preview) |
| 9 | MiMo-V2.6-Pro-RL | Xiaomi | 1020 / 42 | ✅ MIT | [weights](https://huggingface.co/XiaomiMiMo/MiMo-V2.6-Pro-RL) |
| 10 | Muse Spark Open | Meta | 816 / 42 | ⚠️ Muse Model License | [weights](https://huggingface.co/meta-models/Muse-Spark-Open-816B-A42B-NVFP4) · [licence](https://huggingface.co/meta-models/Muse-Spark-Open-816B-A42B) |

- **Licence marks.** ✅ cleared; ✅ (use policy) cleared, but the policy bans creating malicious code;
  ⚠️ cleared with conditions. Read `roster.py show <id>`: keep ⚠️ use non-commercial, never serve a model to
  others, keep notices, and add the attribution line a licence asks for.
- **PoC roles.** Models whose use policy bans malicious code (Amazon Ergo, the Inkling family, Muse
  Spark Open) plan, analyse, refute and judge; they do not build PoCs unless you pass `--allow-aup-poc`.
- **Pin and record** repository, revision and checkpoint precision in the runs log. Refresh the roster
  monthly; `tests/test_roster.py` fails until the examples are regenerated.

## Command options
All commands take `--json`. Run them with `python scripts/<script> <command> --help` for the full list.

| Command | Key options |
|---|---|
| `team_opt.py lint PLAN` | `--strict` (warnings also fail), `--assume-r` (panel error correlation when the plan gives none); `-` reads the plan from standard input |
| `team_opt.py attempts` | `--q` and `--rho`, or `--findings --runs --config` to fit them from logs; `--cost-per-attempt`, `--min-gain`, `--alt-gain-per-cost`, `--max-k` |
| `team_opt.py jury` | `--p` (one accuracy, or a comma-separated list for critics of unequal accuracy), `--r`, `--n-max`, `--min-gain` |
| `team_opt.py compose POOL` | `--budget`, `--enumerate 0-3` (3 carries the 1 - 1/e guarantee when there are no quotas), `--lam` (net value), `--curve N` |
| `team_opt.py assign FIT` | Constraints live in the file (tier gap, reviewer family policy, skill cap, required skills, conflicts) |
| `population.py metagame GAME` | `--current` (how exploitable today's mix is), `--band`, `--solver simplex\|rmplus` |
| `population.py monitor FINDINGS` | `--runs`, `--votes`, `--games`, `--window K`, `--cheap-configs`, `--fail-on-alarm`, `--list-checks` |
| `roster.py rank` | `--weights C,S,E,L`, `--sensitivity` (rank under every weight set in the roster) |
| `roster.py list` | `--status`, `--kind`, `--max-vram GB`, `--role`, `--modality`, `--family`, `--picks` |
| `roster.py show ID`, `fit`, `pool`, `markdown` | `fit`: `--models`, `--allow-aup-poc`, `--out`; `pool`: `--models`, `--cells`, `--budget`, `--out`; `markdown`: `--section` |

## The 18 design principles
Evidence and the rule or check that enforces each: `reference/principles.md`.
1. Optimise the budget curve, not a ratio; always run a best-single x k baseline.
2. Make pipelines the unit; add them greedily by marginal coverage per cost.
3. Select members on what they add (best-of-k on hard planted bugs), and rotate them.
4. Assign models to roles from a fit matrix; keep partners comparably strong.
5. Give each hunter a named perspective tied to a trust-boundary niche; keep one boundary spanner.
6. Knowledge and skills before headcount: 1-3 skills and about 5 tools per agent.
7. Force diversity of method, not just vendor; measure shared misses.
8. Run different models as a parallel portfolio, never mixed inside one deliberation.
9. Independence before interaction; semi-isolated cells that share verified artefacts.
10. Make agents list evidence only they hold before any discussion (hidden profiles).
11. Lenient discovery, strict acceptance, with an escalation ladder from cheap to expensive checks.
12. Disconfirm with real dissent from agents using different methods.
13. Allocate effort like a search problem; stop with species counts.
14. Split any team gain into selection and complementarity.
15. Use competition for selection, with memory, an equilibrium ranking and independent oversight.
16. Learn online, cheaply, with an exploration floor.
17. Search the harness offline against hard oracles, with a held-out split.
18. Credit precisely; only execution decides.

## Limits
- LLM agents do not choose effort strategically, so contest *incentive* results do not transfer; contest
  *selection* results do.
- Coverage, jury and search results assume isolation until submission; debate and shared scratchpads
  break them.
- Jury gains need critics better than chance on the bug class; on novel trust-boundary classes they may
  not be. Never vote candidates out.
- `compose` treats different configurations as independent, so it is optimistic. On measured runs use
  `orch_metrics.py select`, which keeps correlated misses.
- Detection rates drift with model and target versions: pin versions, refit weekly.
- "Confirmed" means a clean-environment reproduction by the gate (`redteam-evidence-gate`); model judges
  and agreement are never evidence.
- No published work optimises teams for logic bugs at hypervisor, microVM or TEE boundaries; the planted-
  bug experiments in `reference/experiments.md` are how you find out.

## Files
- `scripts/team_opt.py`: rules, lint, attempts, jury, compose, assign.
- `scripts/population.py`: metagame, monitor (`--list-checks` prints the catalogue).
- `scripts/roster.py`, `templates/open-models.yaml`: the open-weight model roster (rank, list, show, fit, pool, markdown).
- `templates/team.example.yaml`, `templates/team.schema.json`: the run-plan format.
- `examples/`: a plan that breaks many rules, a pool, a fit matrix, two games, synthetic monitor logs, and
  `pool.open-models.yaml` / `fit.open-models.yaml` generated from the roster (priors).
- `reference/theory.md`: the formal model, results, formulas and assumptions.
- `reference/principles.md`: the 18 principles with evidence and enforcement.
- `reference/lint-rules.md`: the lint rules (T01-T28, plus a plan-structure check T00).
- `reference/pathologies.md`: the 15 monitor checks with remedies.
- `reference/recipe.md`: offline search, online selection, skills per agent, credit, what not to do.
- `reference/fields.md`: what each field contributes and what transfers to LLM agents.
- `reference/experiments.md`: planted-bug experiments that settle the open questions.
- `reference/open-models.md`: the ranked roster, staffing rules, method, scores and exclusions.
- `reference/formats.md`: input formats.
- `tests/`: self-tests (`python tests/test_team_opt.py`, `python tests/test_population.py`,
  `python tests/test_roster.py`).

## Safety
Test only systems you own or are authorised to test. Planted bugs live in disposable lab builds. Report
real findings through coordinated disclosure. Hunts, proofs of concept and target priorities belong in
the private overlay of `sandbox-vuln-kb`, never in this public package.
