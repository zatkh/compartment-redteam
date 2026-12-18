---
name: redteam-tournament
user-invocable: false
description: >
  Run competing red-team cells and a blue (invariant-keeper) team as a repeated tournament over a shared
  archive of trust-boundary cells (layer x interface x violated assumption) for sandbox, VMM, hypervisor,
  TEE and agent-sandbox targets. Covers isolation between cells, archive novelty scoring, a hall of fame
  against forgetting, planted canaries, rotation of model families, anti-collusion and anti-gaming rules,
  and the metrics that reveal collapse, cycling and disengagement. Use it when running more than one red
  cell, when findings turn repetitive, or when pitting attack and defence models against each other.
---

# Red-team tournament

**Why compete, and what competition can and cannot do.**
- Defenders that adapt push attackers from simple to subtle attacks over rounds (`amazon-nova-2025`).
- A diversity archive with a similarity filter found 66 jailbreaks vs 14 for a baseline; without the filter, diversity collapsed (`rainbow-teaming-2024`).
- Optimising one side against a fixed opponent collapses it into a narrow set of attacks (`rtg-2023`). Co-evolving both sides beats training either against a static opponent (`self-redteam-2026`, `ssr-2025`).
- A strategy digest shared across teams beat independently guided teams about 3.7:1, in a small vendor-authored study (`g-ctr-2026`).
- LLM agents do not choose how hard to try. Competition helps through **selection and scoring** (more independent attempts, rewards for new findings), not motivation.

## Structure
| Part | Who | Rules |
|---|---|---|
| Red cells | 2 cells for deep, well-understood targets; 3–4 for new or uncertain ones. Each is a hunter pair (reasoner + coder) | Equal budgets. Different model families across cells where possible. No sharing of hypotheses inside a round |
| Blue team | Invariant keepers from a family that does not hunt this round | Defend in court (`redteam-adversarial-review`); write invariants and monitors; harden *test builds only* between rounds |
| Referee | Evidence gate, jury from a third family, archivist script | Only the gate confirms; only the archivist scores |
| Round | One day | Isolation inside the round; between rounds, publish the archive, killed claims, new invariants and a short digest of under-explored cells |

**Framing (lessons from Team A / Team B).** Give each cell a testable question about a boundary, not a conclusion to defend; compose cells from different assumptions and methods; the referee oversees the procedure. A red team chosen for its views confirmed them (`teamb-1976`, `ssci-1978`).

## Archive (quality-diversity grid)
- **Cell** = `layer | interface | assumption` from the `sandbox-vuln-kb` taxonomy (add `product` for large targets).
- Each cell keeps the best finding per `bug_key` (highest evidence level, then severity) and the list of killed claims, so killed claims are not resubmitted.
- **Similarity filter:** a candidate with the same cell and mechanism as an archived bug is a duplicate and scores nothing. The archivist assigns `bug_key = product:component:mechanism:assumption`.
- **Hall of fame:** every confirmed bug and every blue invariant is kept forever.
  - A new invariant must hold against every hall-of-fame reproducer (no regressions).
  - A red cell scores in a hardened area only with a new mechanism.

## Scoring (`orch_metrics.py tournament findings.jsonl --archive archive.json`)
| Event | Points (× severity weight 0.5 + severity/4) |
|---|---|
| Confirmed finding in a cell no one has hit yet | 3 |
| New bug in a cell already hit | 2 |
| Higher evidence level for an archived bug | 1 |
| Duplicate | 0 |
| Rejected submission | −0.5 (`--penalty`) |
| Planted bug | Reported separately; calibration, never score |

- **Blue** is scored on court accuracy (rebutted claims that were rejected, conceded claims that were confirmed) and on invariants that later caught candidates.
- A defence that rebuts everything is useless. "Rebutted but confirmed" is the worst blue outcome, just as Amazon's tournament penalised defenders that refused useful work.
- Scores are for allocating next round's budget and choosing which configurations to keep, not for prompting agents.

## Keeping the arms race productive
Lessons from competitive co-evolution and league training; each is cheap to implement on top of the archive.
- **Promote by dominance.** A configuration becomes champion only if it beats every earlier champion on the hall of fame (`dominance-tournament-2004`).
- **Test against the past.** Evaluate each new blue invariant or defence against current red elites, a sample of the hall of fame and some old, retired attacks; reserve a fixed share (about 15%) of evaluations for old opponents (`alphastar-2019`, `rosin-belew-1997`).
- **Pareto archive for blue.** Keep attacks that separate defences; admit a defence only if no archived defence dominates it on the archived attacks (`ipca-2004`, `pareto-coevo-2001`).
- **Clone-robust rankings.** Rank configurations with Nash averaging or alpha-Rank, not Elo or averages; duplicated configurations must not inflate a family (`nash-averaging-2018`, `alpha-rank-2019`).
- **Keep it engaged.** Aim for red success between about 0.2 and 0.8 per cell; reward the injector for planted bugs that defenders catch only sometimes (`virulence-2004`, `poet-2019`).
- **Fitness sharing.** A bug found by several cells is worth less to each (the Shapley split in `orch_metrics.py credit --by team`) (`rosin-belew-1997`).
- **Islands.** Each cell keeps a private archive; between rounds migrate a few top findings, never wholesale; periodically reseed the weakest cells from a survivor's best (`funsearch-2024`).
- **Solve the meta-game.** After each round put red success rates in a red x blue matrix and run
  `python ../redteam-team-optimiser/scripts/population.py metagame round.json`: keep configurations in the
  equilibrium support, retire those with zero weight for two rounds, and add a new one only if its payoff
  against the equilibrium beats the game value (`psro-2017`, `nash-averaging-2018`).
- **An objective yardstick.** Track recall on a fixed planted-bug benchmark beside opponent-relative scores, to catch mediocre stable states (`watson-pollack-2001`, `solution-concepts-2004`).

## Rotation, independence and canaries
- Rotate model families between red, blue and jury every week. A family never judges a cell it hunted.
- The moderator redacts dossiers. The jury never learns which cell submitted a candidate (`ai-control-2024`, `capa-2025`).
- Each round mixes in planted true bugs and known-false claims. Track false-promote and false-rebut rates.

## Pathologies to watch
| Pathology | Symptom | Metric | Fix |
|---|---|---|---|
| Collapse | Cells resubmit the same few mechanisms | New cells per round trending to 0; share of points from the top 3 cells | Raise the novelty weight; close saturated cells; give each cell random skill subsets (`redteam-eval` swarm arm) |
| Trivial drift | Many easy or shallow findings; severity falls | Mean severity; share of E3 findings | Points only at E3; graded planted difficulty (`ssr-2025`) |
| Cycling / forgetting | Old mechanisms break new invariants again | Hall-of-fame regression rate | Test every new invariant against the whole hall of fame |
| Disengagement | One cell scores 0 for several rounds | Rounds with zero points per cell | Rebalance budgets, change the cell's surface or partner models |
| Over-rebuttal | Blue rebuts planted bugs | `rebutted_but_confirmed` count | Replace the defence family |
| Collusion | Jury promotes known-false canaries | Canary false-promote rate | Rotate, redact, third family (`secret-collusion-2024`) |
| Gate gaming | Findings reproduce only in the hunter's own session | E3 set only by the gate | Gate integrity rules (`redteam-evidence-gate`) |
| Mediocre stable state | Opponent-relative scores rise while planted-bug recall stays flat | Recall on the fixed benchmark | Re-seed opponents; raise novelty pressure (`watson-pollack-2001`) |
| Overfitting to partners | Sub-teams do well together but badly with others | Score drop when cells swap partners (above about 20%) | Re-mix pools; randomise conventions (`psro-2017`, `other-play-2020`) |
| Free riders | An agent's Shapley credit stays near zero | `orch_metrics.py credit` over several rounds | Replace or re-role it (`vdn-2018`, `coma-2018`) |
| Diminishing returns | New root causes per doubling of compute near zero | `recapture` and finds per log-budget | Move budget to new surfaces or a different method (`bohme-falk-2020`) |

`python ../redteam-team-optimiser/scripts/population.py monitor` computes 15 of these checks from the logs
and prints a remedy for each alarm (`../redteam-team-optimiser/reference/pathologies.md`).

See `reference/round-checklist.md` for the daily checklist.
