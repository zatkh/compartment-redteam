# Population failure patterns

`python scripts/population.py monitor findings.jsonl --runs runs.jsonl --votes votes.jsonl --games games.jsonl`
computes these checks from the logs. Each returns **ALARM**, **WATCH**, **OK** or **NO-DATA** (a log or
field it needs is missing), with the value, the threshold and the remedy. `--window K` (default 5) sets
how many recent rounds or runs a trend uses; `--cheap-configs` names the cheap baseline configurations
for M06; `--fail-on-alarm` exits 1 on any ALARM so a scheduler can stop the next round.

Thresholds are starting heuristics proposed by the research review, not published values. The
"Principles" column refers to `principles.md`. This page is generated from
`population.py monitor --list-checks --json`.

| Check | Pathology | Metric | Alarm | Needs | Remedy | Sources | Principles |
|---|---|---|---|---|---|---|---|
| M01 | cycling | Share of cyclic red-config triples (margin > 0.05, from shared blue opponents) and Kendall tau of Bradley-Terry vs Nash-averaged ranks | tau < 0.5, or tau undefined with any cyclic triple; WATCH if cyclic triples exist but tau >= 0.5 | games: round, red, blue, red_success; games: plays (optional) | Rank and keep red configs by Nash averaging (metagame symmetric), not mean win rate; keep past opponents in an archive | `ciao-1995`, `nash-averaging-2018`, `dominance-tournament-2004` | 15 |
| M02 | forgetting | Games rows where an archived red config is replayed against a newly promoted blue config and still succeeds | any such row with red_success > 0 | games: round, red, blue, red_success; games: red_archived, blue_promoted | Block the blue promotion; add the archived attacks to blue's regression suite and replay a hall of fame every round | `rosin-belew-1997`, `ipca-2004`, `alphastar-2019` | 15 |
| M03 | disengagement | Share of live (red, blue) pairs in the latest round with red success outside [0.2, 0.8]; overall red success that round | share > 0.5; WATCH if overall red success is outside [0.2, 0.8] | games: round, red, blue, red_success | Re-pair opponents near 50% success: handicap the stronger side, add intermediate configs, sample opponents by skill | `watson-pollack-2001`, `virulence-2004` | 15 |
| M04 | mediocre stable state | Slopes per round over the last K rounds of mean red success (games) and of planted-bug recall (findings + runs) | red success slope > 0.01 per round while planted recall slope < 0.01 per round (flat or falling) | games: round, red, blue, red_success; runs: round, planted; findings: planted_id | Score red against fixed planted bugs and an archive, not only current blue; reward new cells; refresh the blue side | `watson-pollack-2001`, `solution-concepts-2004` | 13, 15 |
| M05 | over-specialisation | Per round: distinct cells with confirmed findings, entropy over violated-assumption classes, distinct confirmed bugs | cell and entropy slopes both < 0 over the last K rounds while confirmed bugs rise; WATCH if only one of them falls | findings: round, cell.layer/interface/assumption, verdict | Reward coverage of empty cells (MAP-Elites style archive), steer hunters to under-covered assumptions, cap credit per cell | `map-elites-2015`, `equilibrium-ratings-2025` | 7, 15 |
| M06 | collapse to trivial bugs | Per round share of confirmed real bugs also found by --cheap-configs (slope over last K rounds); mean reports per root cause | cheap-found share slope > 0.02 per round, or mean reports per root cause > 3 | findings: round, config, bug_key, verdict; --cheap-configs | Discount bugs the cheap baseline finds, deduplicate by root cause before scoring, add hard planted bugs | `virulence-2004`, `klees-2018`, `ssr-2025` | 13, 15 |
| M07 | clones | Jaccard similarity of confirmed bug sets for agent pairs with >= 3 confirmed bugs each, plus coverage Shapley share | Jaccard >= 0.8 and one of the pair has Shapley share < 5%; WATCH if Jaccard >= 0.8 but both earn >= 5% | findings: agent, verdict, bug_key/planted_id; runs: members (optional) | Retire one clone or change its model family, method or skills; rank by Nash averaging so clones do not inflate | `nash-averaging-2018`, `hydra-2010`, `cupid-2020` | 3, 7 |
| M08 | overfitting to partners | Mean relative drop of red success when a config's partners are swapped (swap rows) against its baseline_success | mean drop > 20% | games: round, red, blue, red_success; games: swap, baseline_success | Evaluate with rotating partners (other-play), mix partners from the archive, prefer configs that hold up under swaps | `psro-2017`, `other-play-2020` | 15 |
| M09 | free riders | Exact coverage Shapley share per agent (w_b/\|finders\| per run), summed over completed runs in the last K rounds (or runs) | an agent present in at least K of those runs has share < 1% | findings: agent, verdict, bug_key/planted_id; runs: members.agent, round (optional) | Drop the agent or give it a distinct target, method or role; confirm with a budget-matched ablation (orch_metrics) | `vdn-2018`, `coma-2018`, `sqddpg-2020`, `shapley-1953` | 18 |
| M10 | verifier gaming | Among non-pending findings with claimed_level >= 3, share with gate evidence_level < 3 or verdict rejected; confirmed decoys | share > 0.2 (WATCH > 0.1), or any planted_negative confirmed | findings: claimed_level, evidence_level, verdict, planted_negative | Audit the gate: reproduce in a clean lab, rotate sealed decoys, penalise over-claims, keep the verifier out of red's reach | `dgm-2025`, `mast-2025`, `aixcc-sok-2026` | 11, 18 |
| M11 | diminishing returns | Slope of cumulative distinct confirmed real bugs on log2(cumulative cost), one point per round, over the last K rounds | slope < 0.5 new bugs per doubling of spend (WATCH < 1) | runs: round, cost_usd; findings: bug_key, verdict | Move budget to diversity: new targets, cells, methods or model families rather than more of the same runs | `bohme-falk-2020`, `stads-2018` | 13 |
| M12 | harm from mixing models | Distinct confirmed bugs per unit cost of configs whose members span 2+ model families vs single-family configs | best mixed config <= best single-family config | runs: config, cost_usd, members.model_family; findings: verdict | Prefer the best single family with sampled diversity (self-mixture) unless a mixed team wins a budget-matched ablation | `self-moa-2025`, `econ-2025` | 8, 14 |
| M13 | reliability failures | Share of runs, and of run cost, with status crash, oom, timeout or error in the last K rounds | run share > 5% or cost share > 10%; WATCH if any run failed | runs: status, cost_usd | Fix the harness before tuning the team: retries, resource limits, checkpoints; leave failed runs out of comparisons | `aixcc-sok-2026` | 18 |
| M14 | conformity and hidden profiles | Share of votes whose initial_vote moved to the final majority; findings with unique_evidence items not in addressed | flip rate > 0.2 or any unaddressed unique evidence; WATCH if the flip rate rises over rounds | votes: vote, initial_vote; findings: unique_evidence, addressed | Collect blind first votes and aggregate them; make the aggregator answer each unique evidence item; add a devil's advocate | `benchform-2025`, `lorenz-2011`, `stasser-1985`, `lu-2012` | 9, 10 |
| M15 | common-mode failure | Mean pairwise Jaccard of agents' missed planted bugs, pairs with different methods vs pairs with the same method | cross-method mean >= 0.9 x same-method mean, with at least 2 pairs of each kind | runs: planted, members.method; findings: agent, method, planted_id | Methods do not diversify misses: add a truly different method or model family; check with orch_metrics correlation | `knight-1986`, `ron-2026`, `eckhardt-1985` | 7 |

## Acting on alarms
Work through alarms in this order; earlier ones corrupt the later checks.
1. **Reliability (M13).** Failed runs distort every count. Fix the harness first.
2. **Verifier gaming (M10).** If the gate can be gamed, no confirmed count can be trusted. Audit the gate
   (`redteam-evidence-gate`, gate integrity) before changing the team.
3. **Credit (M07, M09).** Retire clones and free riders, or give them a different method, cell or role;
   confirm with a budget-matched ablation (`redteam-eval`).
4. **Diversity (M05, M06, M11, M15).** Move budget from more of the same to new cells, methods or
   families; reward empty cells; discount bugs a cheap baseline finds.
5. **Mixing (M12).** Prefer the best single family sampled k times unless a mixed team wins a
   budget-matched ablation; mix families in parallel portfolios, not in one deliberation.
6. **Competition (M01-M04, M08).** Rank by Nash averaging (`population.py metagame`), replay the hall of
   fame, keep red success in the band, score against fixed planted bugs and rotate partners.
7. **Social (M14).** Collect blind first votes; make the aggregator answer every unique evidence item.

## Measured elsewhere
- **Collusion and over-rebuttal** in the court are measured with planted true bugs and known-false
  claims (`redteam-adversarial-review`; `orch_metrics.py tournament` and `panel`).
- **Bugs left** and stopping: `orch_metrics.py recapture` (`redteam-eval`).
- **Selection vs complementarity** of a team's gain: `orch_metrics.py partition`.
