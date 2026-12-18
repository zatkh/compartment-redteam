# Experiments that settle the open questions

No published work optimises agent teams for logic bugs at hypervisor, microVM, enclave or agent-sandbox
boundaries, and several results from other fields are conditional. These experiments answer the
questions that change team decisions. Run them on planted-bug builds in a lab you control.

## Common design
- **Benchmark.** Seal planted bugs in about 10% of hunt units, one per trust-boundary cell where possible
  (layer | interface | violated assumption: shape, order, timing, provenance, identity, completeness,
  uniqueness). Include logic bugs with no crash; their oracles come from `redteam-evidence-gate`
  (invariant monitors, differential tests, model-checking counterexamples). Add planted negatives
  (decoys with no bug) to measure false confirmations.
- **Splits.** Search, validation and held-out sets split by target family. Report the held-out result.
- **Fairness.** Equal budgets per arm, at least 3 seeds, paired comparison on the same planted bugs,
  pinned model and target versions. Plan runs with `../../redteam-eval/scripts/plan_ablation.py`.
- **Models.** Use open-weight models from `open-models.md` so arms are reproducible: pin repository,
  revision and checkpoint precision, and keep reviewers in families that produced nothing.
- **Decision rule first.** Write down which result changes the team before running.
- **Logs.** Findings and runs in the `redteam-eval` formats, including the optional fields `method`,
  `claimed_level`, `planted_negative`, `unique_evidence`, `addressed`, `initial_vote`, `round` and
  `status`, so `population.py monitor` can run on every experiment.

## The experiments
| # | Question | Why it is open | Arms (budget-matched) | Measure | Decide |
|---|---|---|---|---|---|
| X1 | Does a team beat the best single configuration repeated k times? | *Derived* P2 says not on ratio; equal-budget single agents often match teams (`tran-kiela-2026`) | S: best single x k; T: team from `compose`; budgets B/4, B/2, B | Observed J(B) curves vs `compose --curve` prediction; `orch_metrics.py summary`, `partition` | Adopt T only if it beats S at the operating budget on paired planted bugs; if the selection effect dominates, simplify to S plus cheap diversity |
| X2 | How many repeats of one configuration pay? | Aggregate recall flattens with a heavy left tail (`monkeys-power-2025`) | Best configuration with k = 1..8 independent attempts; at the predicted switch point, a second method instead | `attempts --findings --runs --config`: fitted q and rho, predicted vs observed recall | Set the default attempts per unit from the fit; switch method where the next attempt's gain per cost falls below the alternative's |
| X3 | What should cells share? | Opinion sharing narrows without improving (`lorenz-2011`, `benchform-2025`); a computed strategy digest helped once (`g-ctr-2026`) | None; verified artefacts only (reproducers, invariants, counterexamples); artefacts plus a computed digest; free-text hypotheses | Distinct confirmed bugs; cell entropy (monitor M05); vote flip rate (M14) | Keep the cheapest option within noise of the best |
| X4 | How connected should cells be? | Simulations favour 5-10% cross-links; one human experiment favoured dense networks (`lazer-2007`, `fang-2010`, `mason-2012`, `bernstein-2018`) | Isolated cells; sparse links at checkpoints; full connection; on a deep and a wide target | Time to first confirmation per planted bug; distinct bugs; diversity | Choose topology per target kind (deep vs wide) |
| X5 | How big and how mixed should a critic panel be? | Correlated critics are worth at most 1/r; same-family judges favour their own family (`clemen-winkler-1985`, `capa-2025`, `correlated-errors-2025`) | 1, 3, 5 critics; one family vs three families | Accuracy on planted positives and negatives, r, n_eff (`orch_metrics.py panel`) vs `jury` prediction | Panel size and family mix for `redteam-adversarial-review` |
| X6 | How many skills per agent? | 1-3 curated skills help, more help less, self-written ones hurt (`skillsbench-2026`); selection degrades as similar skills pile up (`skill-shadowing-2026`) | 1, 3 and 6 curated skills; random skill subsets per instance (swarm) | Skill main effects (`orch_metrics.py skills`); wrong-skill picks | Skill cap and packs per role in `assign` |
| X7 | Pair, alloy or repeat models in the hunter role? | Mixing helps in parallel portfolios, hurts in deliberation; alloying helped in one industry report (`xbow-alloy-2025`, `self-moa-2025`, `econ-2025`) | One family x 2; two families in parallel; two families alternating within one session | Union recall; miss correlation (`orch_metrics.py correlation`); cost | Vendor policy per role |
| X8 | How many competing red cells? | Contest theory says two strong entrants for deep problems, more under uncertainty, for strategic humans (`fullerton-mcafee-1999`, `terwiesch-xu-2008`) | 2 vs 4 red cells on a deep target and on an uncertain target; success band control on and off | `metagame` value and support; monitor M03, M04 | Cell count per target kind |
| X9 | Does online selection beat a fixed choice? | Live bandit choice ended about level with uniform choice in one study (`shinkaevolve-2025`); router gains were on replayed logs (`pilot-2025`) | Thompson sampling with an exploration floor; uniform; fixed best; planted canaries as dense reward | Cumulative confirmed bugs; regret against the best fixed configuration in hindsight | Keep the bandit only if it beats fixed best or catches a regression |
| X10 | How should the gate's queue be run? | Lenient generation can flood the gate; no reviewed work treats acceptance as a queue | First in, first out; ordered by weighted votes and cell novelty; with an admission cap per configuration | Confirmed bugs per gate-hour; time to confirmation; planted bugs dropped | Queue policy for `redteam-evidence-gate` |

## Model arms from the roster (snapshot 6 December 2026)
Defaults drawn from the ten roster picks in `open-models.md`; swap in measured leaders once you have them.

| # | Arms |
|---|---|
| X1 | S: DeepSeek-V4.1-Flash-1017 x k. T: the team `compose` builds from the ten (`examples/pool.open-models.yaml` as a start) |
| X2 | DeepSeek-V4.1-Flash-1017 with k = 1-8; switch arm MiMo-V2.6-Flash-RL or GLM-5.3 |
| X3, X4 | Hunters DeepSeek-V4.1-Flash-1017 and Amazon Ergo; reviewer GLM-5.3 held fixed |
| X5 | Producers DeepSeek and Ergo; one-family panel GLM-5.3 x 3 seeds; three-family panel GLM-5.3, MiniMax-M3.1-Flash, Hy4-preview; panels of 1, 3, 5 (add Inkling 2 Small, MiMo-V2.6-Pro-RL) |
| X6 | DeepSeek-V4.1-Flash-1017 hunter with 1, 3 and 6 skills, plus a swarm arm |
| X7 | DeepSeek x 2; DeepSeek and Ergo in parallel; DeepSeek / Ergo alternating; replicate with GLM-5.3 and MiMo-V2.6-Pro-RL; weak-partner control with Inkling 2 Mini or gpt-oss-120b |
| X8 | Two red cells (DeepSeek, Ergo) vs four (add GLM-5.3, MiniMax-M3.1-Flash) |
| X9 | Thompson sampling over the ten plus Inkling 2 Mini as a cheap arm |
| X10 | Any fixed team |

Ergo, the Inkling models and Muse Spark Open stay out of PoC building by default (their use policies ban
malicious code); see `open-models.md`.

## Reading the results
- Report effect sizes with intervals over seeds, not single numbers.
- A result on one target family is a hypothesis for the next; re-run X1 and X2 when the model or target
  version changes.
- Add every result you rely on to the evidence base as a local note, and cite it in the plan.
