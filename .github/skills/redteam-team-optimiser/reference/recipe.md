# Recipe: choosing and tuning the team, models and skills

Evidence-backed steps for optimising the red team once it runs end to end. Cite records with
`litq.py show <id>` in `orchestration-research`. Commands are in `../scripts/` (`team_opt.py`,
`population.py`) and `../../redteam-eval/scripts/orch_metrics.py`. Where a step is our own suggestion rather than a
published result, it says so.

## What moves results, in order of evidence strength
| Lever | Typical effect in published work | Sources |
|---|---|---|
| Curated domain knowledge, documents and worked examples per role | Largest: one AIxCC model went from 32.7% to 86.4% PoV success with domain context; per-expert documents worth 2.1x; demonstrations worth 6.2 points | `atlantis-2025`, `hptsa-2024`, `enigma-2025` |
| 1-3 focused, curated skills per agent | +16.6 pp on average (+18.9 pp on security tasks); 4 or more skills help less; self-written skills hurt | `skillsbench-2026`, `asi-2025` |
| Harness search with diagnostic feedback from the target | Large gains (35.2% to 84.3% in one study), but often measured on the search tasks | `agentflow-2026`, `cyberevolver-2026`, `metavul-2026` |
| Specialists with their own small tool sets under a planner | 1.3-2.6x vs one generalist; about 5 tools per agent best | `hptsa-2024`, `magentic-one-2024`, `anytool-2024`, `d-cipher-2025` |
| Parallel portfolio of different models and scaffolds | +5 to +27% relative coverage | `cybergym-2025`, `csi-2026`, `ab-mcts-2025`, `aixcc-sok-2026` |
| Mixing models inside one deliberation | Negative (-1 to -8 points) | `econ-2025`, `talk-isnt-cheap-2025`, `self-moa-2025` |
| Learned topology and message pruning | +2-3 points, 40-87% fewer tokens | `g-designer-2024`, `agentprune-2024`, `sparse-debate-2024` |
| Training role models (SFT or RL) | +1 to +10 points on maths and code with small open models, high GPU cost | `multiagent-ft-2025`, `malt-2024`, `rema-2025`, `marft-2025` |
| Personas and personality traits | About zero | `machinesom-2023` |

## A. Offline search on a planted-bug benchmark
1. **Benchmark first.** Plant bugs at every boundary you care about (device models, hypercalls,
   jailer, enclave edges, sandbox policy and IPC, agent tool bridges), including logic bugs; split by
   target family into search / validation / held-out. Several published gains are measured on the
   search set (`agentflow-2026`, `cyberevolver-2026`, `mas-zero-2025`).
2. **Structure layer.** Search roles present, topology (ledger orchestrator, sparse graph or
   blackboard), model per role, 1-3 skills per role, budget split and information views with Bayesian
   optimisation plus successive halving; objectives are confirmed bugs and cost, with false positives
   as a constraint (`archon-2024`, `seq-halving-2013`, `hyperband-2018`).
3. **Text layer.** Optimise role prompts, skill text and demonstrations on the top 3-5 structures with
   GEPA fed by crash logs and gate verdicts; MIPRO-style demonstration selection (`gepa-2025`,
   `mipro-2024`).
4. **Harness layer.** Diagnostic rewriting or population beam search on the best 1-2 structures, always
   with an archive of past variants and a cost cap (`agentflow-2026`, `cyberevolver-2026`, `dgm-2025`).
5. **Portfolio.** Add configurations greedily by marginal planted-bug coverage per unit cost
   (`team_opt.py compose` from solo profiles; `orch_metrics.py select` on measured runs, which keeps
   correlated misses; guarantees in `theory.md`).
6. **Size and check.** Repeats per configuration with `team_opt.py attempts`, critic panels with
   `team_opt.py jury`, models and skills per role with `team_opt.py assign`; lint the final plan with
   `team_opt.py lint`.
7. **Hygiene.** At least 3 seeds at the final stage, paired comparisons on the same bugs, and an
   equal-cost best-single-agent baseline (`redteam-eval`).

## B. Online selection in daily runs
- Arms are configurations from the offline Pareto set and the model per role inside a configuration.
- Contextual Thompson sampling or LinUCB, warm-started from offline results, with context = boundary
  type, language, code size and past findings; discount old rewards; keep about 10% exploration
  because model upgrades can regress (`pilot-2025`, `thompson-tutorial-2018`, `sandboxescapebench-2026`).
- Inside a run, grow PoCs as a tree, choosing action and model per node by Thompson sampling, scored
  by oracle progress (reached target function, then sanitizer hit or invariant broken) (`ab-mcts-2025`).
- Escalate to a stronger model only on a near miss reported by the oracle; cheap filter first, then
  agent analysis on the top fraction; per-role budget keys behind a proxy (`automix-2023`,
  `cascade-routing-2024`, `roboduck-2025`, `atlantis-2025`).
- For critical steps, run 2-3 vendors in parallel and keep the first verified success (`roboduck-2025`).
- Expect bandit model choice to save budget and catch regressions more than to raise final quality
  (`shinkaevolve-2025`).

- After each round, solve the red-vs-blue meta-game (`population.py metagame`) to keep, retire or add
  configurations, and run `population.py monitor` for the failure patterns in `pathologies.md`.

## C. Skills per agent and routing
- **In context:** 1-3 focused, procedural skills per agent; each says when it applies, what the
  oracle checks and a fallback (`skillsbench-2026`).
- **Tools:** about 5-10 per agent in context (`anytool-2024`, `mcpverse-2025`, `rag-mcp-2025`).
- **Library:** at most about 20 skills per selector; merge near-duplicates; route hierarchically
  (domain, then boundary, then skill) beyond that; monitor wrong-skill picks (`skills-vs-mas-2026`,
  `skill-shadowing-2026`).
- **Allocation:** disjoint skill packs per specialist (cartographer: static analysis; modeller: TLA+;
  harness writer: fuzzing; PoC builder: VM and debugger plus the knowledge base; verifier: oracle
  checks), shared core tools on every agent, and one generalist fallback (`hptsa-2024`,
  `captainagent-2024`).
- **Knowledge base:** inject it at the executor, curated as write-ups rather than raw payloads
  (`craken-2025`).
- **Enforcement:** `team_opt.py assign` applies the cap, required skills and conflicts and drops
  unverified self-written skills; lint rules T08-T10 check the plan.
- **New skills:** only after a verified success; never deploy unverified self-written skills
  (`voyager-2023`, `asi-2025`, `skillsbench-2026`).

## D. Credit, cheaply
- Exact Shapley over at most 5 slots (16-32 configurations), reusing offline evaluations
  (`shapleyflow-2025`); Monte Carlo Shapley beyond that, after a leave-one-out screen (`agentshap-2025`).
- Value = confirmed planted bugs found, never answer similarity.
- Monitor free riders and clones every round (monitor M07, M09).
- Check interactions such as planner x executor model (`d-cipher-2025`).
- Run-level blame: real counterfactual replays from VM snapshots; agent-level blame is usable (about
  69%), step-level is not (about 21%) (`agentracer-2025`, `a2p-2025`, `who-when-2025`).

## E. Not worth doing now
- Many-round or fully connected debate; mixing weaker models into a deliberation (`econ-2025`, `benchform-2025`).
- Personas (`machinesom-2023`).
- Large hypothesis teams: diversity per agent halves from 3 to 7 agents (`diversity-collapse-2026`, `macnet-2024`).
- Training role models or RL meta-agents before you have hundreds of labelled wins (`flowreasoner-2025`, `rema-2025`, `mas-gpt-2025`).
- Giving every agent every tool or skill (`mcpverse-2025`, `skillsbench-2026`).
- The strongest reasoning model in every role: domain context mattered more than model tier (`atlantis-2025`, `buttercup-2025`).
- A model judge as the success signal (`evomac-2024`, `aixcc-sok-2026`).
