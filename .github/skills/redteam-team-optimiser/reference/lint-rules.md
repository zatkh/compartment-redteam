# Lint rules

`python scripts/team_opt.py lint plan.yaml` checks a run plan against these rules. Each hit prints the
rule, its severity, where it applies, a message, the fix and the sources.

- **error:** must be fixed; `lint` exits 1.
- **warn:** fix it or record why it does not apply; `lint --strict` also exits 1 on warnings.
- **info:** worth a look; never changes the exit code.

Principle numbers refer to `principles.md`; sources are ids in `orchestration-research`
(`litq.py show <id>`). Rules without sources are operational. Thresholds are starting heuristics.
This page is generated from `team_opt.py rules --json`; regenerate it after changing a rule.

| Rule | Severity | Principles | Check | Fix | Sources |
|---|---|---|---|---|---|
| T00 | error / warn | - | Plan structure: pipelines present, ids unique, units and agent ids resolve, roles, kinds and methods known. | Fix the plan so that it matches templates/team.schema.json. | operational |
| T01 | error / warn | 1 | budget.baseline_share is missing or below 0.10 (error), or above 0.30 (warn). | Budget a best-single-configuration x k baseline arm at 10-20% of the total. | `tran-kiela-2026`, `harshaw-2019`, `monkeys-2024` |
| T02 | warn | 13, 14 | budget.planted_share is missing or outside 0.05-0.20. | Plant sealed known bugs worth 5-20% of the work to measure recall and calibrate the gate. | `briand-2000`, `bohme-2021`, `ssr-2025` |
| T03 | error | 9 | protocol.isolation_until_submit is not true. | Keep hunters isolated until they submit; share only after independent first passes. | `nemhauser-1978`, `lorenz-2011`, `diehl-1987` |
| T04 | error / warn | 11 | protocol.aggregation is majority or unanimous (error) or weighted (warn). | Never drop candidates by vote: take the union, let the gate decide; weights only order the queue. | `debate-or-vote-2025`, `more-calls-2024`, `nitzan-paroush-1982` |
| T05 | error | 18 | protocol.acceptance is missing, its gate is below E3, or clean_repro is not true. | Accept only at E3 or above with a clean reproduction outside the agent's environment. | `dgm-2025`, `aixcc-sok-2026`, `mast-2025` |
| T06 | error | 11 | No agent has the role verifier. | Add a centralised verifier (an LLM or a non-LLM gate operator with model and family none). | `scaling-agents-2025`, `mast-2025` |
| T07 | error / warn | 12, 18 | Judge or refuter family policy is not different-from-producer, or panel/reviewer families overlap producer families. | Draw judges, refuters and panel critics from families that produced none of the candidates. | `ai-control-2024`, `capa-2025` |
| T08 | error / warn | 6 | An agent carries 4-5 skills (warn) or 6 or more (error). | Give each agent 2-3 focused skills; split the role if it needs more. | `skillsbench-2026`, `skill-shadowing-2026` |
| T09 | warn / info | 6 | An agent has 6-10 tools (info) or more than 10 (warn). | Trim tools to those the role uses; route rarely used tools through a retriever. | `anytool-2024`, `mcpverse-2025` |
| T10 | error | 6 | A skill object is self_written but not verified. | Verify self-written skills on planted bugs before use, or drop them. | `skillsbench-2026`, `asi-2025`, `voyager-2023` |
| T11 | error / warn | 4 | Tier gap between producer agents of one pipeline: 2 or more (error), 1 (warn). | Keep partners in a pipeline comparably strong; move the weaker model to triage or another unit. | `d-cipher-2025`, `x-mas-2025`, `self-moa-2025` |
| T12 | warn | 2, 7 | A deep unit is covered by more than one pipeline, or by none, or its pipeline lacks a modelling method or skill. | Give each deep unit one pipeline with model-checking, spec-reading or invariant-monitoring (or a TLA/invariant skill). | `tran-kiela-2026`, `specular-2026` |
| T13 | info | 2 | A pipeline covers more than 4 wide units. | Fan out: one pipeline per interface group for wide units. | `scaling-agents-2025` |
| T14 | warn | 3, 7 | A pipeline has attempts missing or below 2. | Run at least 2 independent attempts per pipeline; size them with the attempts subcommand. | `cloudflare-audit-2026`, `monkeys-2024` |
| T15 | warn / info | 5 | A hunter pipeline lacks a perspective, two pipelines on one product share one (warn), or a product has no boundary-spanning pipeline (info). | Give each pipeline its own reading perspective and add one boundary-spanning pipeline per product. | `basili-1996`, `porter-1995` |
| T16 | warn | 7 | Hunters use fewer than 2 distinct methods, or one method covers more than 70% of hunters. | Mix methods across hunters (fuzzing, static analysis, model checking, differential, ...). | `knight-1986`, `ron-2026`, `swarm-testing-2012` |
| T17 | warn | 8, 12 | debate_rounds above 1, or the deliberation set is all reasoning models, or it mixes tiers. | Use at most one exchange round; deliberate in same-tier sets that mix model kinds. | `vultrial-2026`, `talk-isnt-cheap-2025`, `x-mas-2025`, `econ-2025`, `self-moa-2025` |
| T18 | warn / info | 9 | share is opinions or full (warn); cells.size_max above 4 or cross_links above 0.15 (info, tune empirically). | Share artefacts, not opinions; keep cells small and sparsely linked, then tune on your own logs. | `lorenz-2011`, `benchform-2025`, `lazer-2007`, `fang-2010`, `mason-2012` |
| T19 | warn | 10 | Pipelines declare 2 or more distinct views but hidden_profile_listing is not true. | Have each agent list facts only its view knows before any merge (hidden-profile listing). | `stasser-1985`, `lu-2012` |
| T20 | error / warn | 11, 12 | Panel has under 2 families (error); its last member adds under 0.2 effective critics, or assumed accuracy is below 0.5 (warn). | Use 2+ families and size the panel with the jury subcommand; below 0.5 accuracy, more votes hurt. | `clemen-winkler-1985`, `ladha-1992`, `correlated-errors-2025`, `more-calls-2024` |
| T21 | warn | 15 | With competition: ranking elo/average, no hall of fame, no success band, overseer not independent, or deep_target_cells outside 1-3. | Rank by Nash averaging, keep a hall of fame, set a success band, use an independent overseer and 1-3 deep cells. | `nash-averaging-2018`, `rosin-belew-1997`, `virulence-2004`, `teamb-1976`, `fullerton-mcafee-1999`, `terwiesch-xu-2008` |
| T22 | warn | 16 | online is missing, its selector is none, or exploration_floor is below 0.05. | Reallocate online with Thompson sampling and keep an exploration floor of at least 0.05. | `pilot-2025`, `thompson-tutorial-2018` |
| T23 | error | 18 | logging.findings or logging.runs is missing. | Log findings and runs (redteam-eval schemas): no credit, recall or baseline without logs. | operational |
| T24 | warn | 7 | More than 5 hunter agents (across pipelines) cover one unit. | Cap hunters per unit at 5; spend the rest on other units or other methods. | `diversity-collapse-2026`, `macnet-2024` |
| T25 | info | 6 | An agent has a persona but neither a method nor a perspective. | Give the agent a concrete method or a reading perspective; a persona alone adds little. | `machinesom-2023` |
| T26 | warn | - | Pipeline budgets sum to more than total x (1 - baseline_share). | Cut pipeline budgets so that the baseline arm keeps its share. | operational |
| T27 | warn | 17 | evaluation.heldout_split is not true. | Tune prompts, skills and team on one split and report on a held-out split. | `archon-2024`, `gepa-2025`, `agentflow-2026` |
| T28 | info | 7 | All producers and all panel members share one family. | Add a second family for review or production: same-family errors are correlated. | `correlated-errors-2025`, `knight-1986` |

## Using the result
1. Run `lint` on every plan before launch and keep its output with the run's logs.
2. Fix all errors. For each remaining warning, either fix it or add the reason to the plan's notes.
3. Re-run `lint` after any change to the team, the protocol or the budget.
4. The summary at the end (families, methods, tiers, attempts, effective panel size, budget split) is a
   quick sanity check of the plan's shape: one family everywhere, one method for every hunter or a
   negative unallocated budget usually signal a problem.
