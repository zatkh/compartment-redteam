---
name: redteam-eval
user-invocable: false
description: >
  Measure whether a multi-agent, multi-model red-team set-up finds more distinct confirmed sandbox, VMM,
  hypervisor, TEE or agent-sandbox bugs than the best single model given the same budget. Plans
  budget-matched ablations (single model, grouped by model type, one vendor with roles, cross-vendor,
  court, competing cells, solo and swarm arms), plants calibration bugs, and computes recall, precision,
  cost per confirmed bug, Shapley credit per agent, model, role or team, correlation of missed bugs
  between models, capture-recapture estimates of bugs remaining, complementarity vs selection, and
  skill main effects. Use it before adopting a new team shape, model or skill, and weekly on daily-run logs.
---

# Red-team evaluation

**Rule zero.** Never claim that a team, model or skill helps without all three of:
1. a budget-matched baseline: the best single model run k times, plus a verifier;
2. recall on planted bugs;
3. at least 3 seeds per arm (5 preferred) on the same targets.

Why: at equal budget a single agent matches multi-agent systems on multi-step reasoning
(`tran-kiela-2026`, `oneflow-2026`); a repeated best model beat a mix of models (`self-moa-2025`);
and reported multi-agent gains often come from extra compute nobody counted.

## Inputs
| File | Written by | Format |
|---|---|---|
| Findings log, one candidate per line | Hunters, then the evidence gate (verdict, evidence level) and the court (defence stance) | `templates/findings.schema.json` |
| Runs manifest, one run per line | `scripts/plan_ablation.py`, then your runner adds `cost_usd` | `templates/runs.schema.json` |
| Planted-bug manifest | Injector role; sealed; only the gate reads it | Your own format; the gate writes `planted_id` into findings |

## Ablation arms (`templates/ablation.yaml`)
| Arm | Set-up | Question |
|---|---|---|
| A | Best single model × k independent runs + same-model verifier | The baseline every other arm must beat |
| B | Grouped by model type (reasoner team + coder team) | Does grouping by kind help? (Evidence says no: `x-mas-2025`) |
| C | One vendor, roles assigned (hunter, harness, refuter, jury) | Value of roles alone |
| D | Cross-vendor, roles assigned | Value of vendor diversity on top of roles |
| E | D + one-round court (defence replaces refuter) | Value of adversarial review |
| F | E + two competing red cells sharing the archive between rounds | Value of competition |
| SX, SY | Solo arms, one family each, full budget | Inputs for `correlation` and `partition` |
| SW | Swarm arm: each run switches optional skills on at random (p = 0.5) | Inputs for `skills` |

`python scripts/plan_ablation.py templates/ablation.yaml --out runs.plan.jsonl` expands the plan and
refuses plans whose budget shares do not sum to 1, or whose jury or refuter shares a vendor family with
the hunters (except in arms A and C, where that is the point).

**Model arms.** Draw arm models from the open-weight roster
(`../redteam-team-optimiser/scripts/roster.py list --picks`; suggested arms per experiment in
`../redteam-team-optimiser/reference/experiments.md`). Record repository, revision and checkpoint precision
in `members[].model` (for example `deepseek-ai/DeepSeek-V4.1-Flash-1017@<revision>:fp8`), and the family in
`members[].model_family`, so `correlation` and `credit` compare like with like.

## Commands
`python scripts/orch_metrics.py <command> findings.jsonl --runs runs.jsonl [--json]`

| Question | Command | How to read it |
|---|---|---|
| Which set-up is best per unit cost? | `summary` | Distinct confirmed bugs, planted recall, gate precision and cost per confirmed bug, with 95% CI half-widths over seeds |
| Who contributed? | `credit --by agent\|model_family\|role\|team` | Exact Shapley credit for the "distinct confirmed bugs" objective: each bug's value is split equally among its finders |
| Do two models miss the same bugs? | `correlation --by model_family --config SX SY` | `phi_of_misses` near 0 means real diversity; high values mean extra vendors add little (`correlated-errors-2025`) |
| How many bugs are left? | `recapture --by run_id --planted-total N` | Chapman, Chao2 and jackknife estimates; the planted line shows how far the estimator undercounts. Needs at least four independent sources; correlated, adaptive hunters make it a lower bound (`briand-2000`, `bohme-2021`) |
| Real complementarity, or just the best member? | `partition --team D --mono x1=SX y1=SY --self-config XX` | Loreau–Hector split of the team's gain (`loreau-2001`); the decisive number is `diversity_gain_vs_self_ensemble` |
| Which skills help? | `skills --config SW` | Main effect of each skill (unbiased Banzhaf estimate under random on/off) with a bootstrap CI |
| Best team for budget B? | `select --budget B` | Greedy budgeted coverage from measured runs, compared with every single-configuration team at the same budget |
| Who wins the tournament? | `tournament --archive archive.json` | Archive-novelty scores for red cells and court accuracy for blue (see `redteam-tournament`) |
| How good is each critic, and how many are worth having? | `panel` (needs per-critic `votes` in the findings) | Accuracy, Brier score and log-odds weight per critic; pairwise error correlation; effective panel size; majority vs weighted vs "surprisingly popular" rules; good vs bad diversity (`nitzan-paroush-1982`, `clemen-winkler-1985`, `brown-kuncheva-2010`, `prelec-2017`) |
| Where should the next round's effort go? | `allocate surfaces.yaml` | Splits effort across cells by prior x detectability and lowers the prior of cells searched without a find (`koopman-1957`, `stone-1975`) |

## Planted-bug calibration
- The injector is a separate role from a family that does not hunt, with a sealed manifest. Sources:
  - reverted public CVE fixes (find them with `kbq.py list --type vuln --layer <layer>` in `sandbox-vuln-kb`);
  - synthetic invariant violations in test builds;
  - known-false claims, used as canaries for the court.
- About 10% of hunt units carry planted bugs. Hunters are never told which.
- Grade difficulty. A naive injector drifts to trivial one-line bugs (`ssr-2025`). Keep planted bugs that 20–80% of baseline runs find, and retire ones that every run finds.
- Only the gate maps a finding to a planted id.

## Decision rules (starting heuristics; tune them on your own data)
1. **Adopt a team** only if its distinct confirmed bugs at equal budget beat arm A, with non-overlapping 95% intervals or a paired sign test (same targets and seeds) at p < 0.05. Otherwise run the best single model k times.
2. **Adopt a cross-vendor pair** only if `phi_of_misses` between the families is low (below about 0.3) and their solo recalls are within about 20% of each other (`self-moa-2025`, `d-cipher-2025`).
3. **Keep a skill in a role** only if its effect interval excludes zero on that target class. Otherwise drop it from that role's skill list.
4. **If `partition` shows selection far above complementarity,** replace the team with copies of its best member.
5. **When `recapture` completeness stays above 0.9 on a surface** for two consecutive weeks, move budget to other surfaces.

## Statistical hygiene
- Same targets, same seeds and randomised run order in every arm. The runner enforces the budget (tokens and tool time), not the agents.
- Commit `ablation.yaml` before running (pre-registration). Do not add arms after seeing results without labelling them exploratory.
- No leakage: arms never see each other's outputs, harnesses are restored before each run, and the planted manifest stays sealed.
- Report intervals, not single numbers. With fewer than 3 seeds, report the result as anecdotal.

Plan-time sizing and population health live in `redteam-team-optimiser`: `team_opt.py attempts | jury |
compose | assign | lint` and `population.py metagame | monitor`. `monitor` reads optional log fields
(findings: `method`, `claimed_level`, `planted_negative`, `unique_evidence`, `addressed`, per-vote
`initial_vote`; runs: `round`, `status`, per-member `method` and `tier`). Record them from the start;
the metrics above ignore them.

## Files
| Path | What |
|---|---|
| `scripts/orch_metrics.py` | All metrics above; standard library only (PyYAML for YAML input) |
| `scripts/plan_ablation.py` | Expands and checks an ablation plan |
| `templates/` | Ablation plan, findings and runs schemas |
| `examples/` | Synthetic logs, court votes and a surfaces file (made by `examples/make_*.py`) used by the self-test |
| `tests/test_orch_metrics.py` | Offline self-test: `python tests/test_orch_metrics.py` |
