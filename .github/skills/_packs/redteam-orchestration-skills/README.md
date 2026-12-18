# Red-team orchestration skills

Seven agent skills that turn published research on multi-agent and multi-model LLM security analysis,
and on the theory of team composition, into working procedure and tools for a sandbox red team
(sandboxes, microVMs and VMMs, hypervisors, VBS-style enclaves, confidential VMs and TEEs, AI-agent
sandboxes). They sit next to the `sandbox-vuln-kb` skill, which supplies targets, the
untrusted-to-trusted taxonomy and known bugs.

**Public sources only.** Every number comes from a cited public paper, proceedings page, vendor post
or repository. No internal or confidential material is included. Hunts, PoCs and target priorities
belong in the private overlay of `sandbox-vuln-kb`, never in this folder.

## The skills
| Skill | Use it to | Main files |
|---|---|---|
| `redteam-team-design` | Plan a run: split work into hunt units, assign models to roles, give each agent a few skills, set budgets and the verification path | `SKILL.md`, `reference/roles.md`, `reference/evidence.md` |
| `redteam-team-optimiser` | Optimise who is on the team and how they collaborate, using game theory, combinatorial optimisation, social choice, search theory, co-evolution and lessons from 18 fields: lint a plan against 28 rules drawn from the research, size repeat attempts and critic panels, compose the team under a budget with guarantees, assign models and skills to roles, solve red-vs-blue meta-games, monitor 15 population failure patterns; pick real models from a ranked roster of licence-cleared open-weight models with download links | `SKILL.md`, `scripts/team_opt.py`, `scripts/population.py`, `scripts/roster.py`, `templates/open-models.yaml`, `reference/` (theory, principles, lint rules, pathologies, recipe, fields, experiments, open models, formats) |
| `redteam-evidence-gate` | Decide when a candidate is confirmed: evidence levels E0-E4, oracles per violated assumption and per layer, lab rules, gate integrity | `SKILL.md`, `reference/oracles.md` |
| `redteam-adversarial-review` | Run a one-round court on contested candidates: dossier, defence, cold refuter, jury from a third model family, canaries | `SKILL.md`, `reference/protocol.md` |
| `redteam-tournament` | Run competing red cells and a blue team over a shared archive; score novelty; watch for collapse, cycling and collusion | `SKILL.md`, `reference/round-checklist.md` |
| `redteam-eval` | Prove a team, model or skill helps: budget-matched ablations, planted bugs, Shapley credit, miss correlation, capture-recapture, complementarity vs selection, skill effects, greedy team selection from measured runs, critic-panel quality, search-theory effort allocation | `SKILL.md`, `scripts/orch_metrics.py`, `scripts/plan_ablation.py`, `templates/` |
| `orchestration-research` | Look up the evidence behind every rule: 358 public works on multi-agent security systems and on the theory of team composition, with links, code status, numbers and caveats | `SKILL.md`, `data/works/*.yaml`, `scripts/litq.py`, `reference/bibliography.md` |

## How they fit together
1. `redteam-team-design` builds hunt units from `sandbox-vuln-kb` (`kbq.py surface | variants | gaps`)
   and staffs each with a hunter pair. `redteam-team-optimiser` lints the plan, sizes attempts and critic
   panels, composes the team under the budget and assigns models and skills to roles.
2. Hunters log candidates. `redteam-evidence-gate` sets the evidence level; cheap checks first.
3. Contested or high-severity candidates go to `redteam-adversarial-review`, then back to the gate for
   reproduction (E3).
4. Confirmed findings enter the archive and are scored by `redteam-tournament`. After each round
   `population.py metagame` decides which configurations to keep, retire or add, and
   `population.py monitor` checks the population for failure patterns.
5. Weekly, `redteam-eval` reports whether the current team beats the budget-matched baseline, which
   models and skills earn their cost, and how many bugs are likely left; the optimiser refits its inputs
   from those logs.
6. `orchestration-research` holds the citations; `litq.py check` keeps every cited id valid.

## Install
```
compartment-redteam/
  .github/skills/            (or wherever your agent loads skills)
    sandbox-vuln-kb/
    redteam-team-design/
    redteam-team-optimiser/
    redteam-evidence-gate/
    redteam-adversarial-review/
    redteam-tournament/
    redteam-eval/
    orchestration-research/
```
Python 3.10+ and PyYAML (`pip install pyyaml`). Self-tests, from this folder:
```bash
python redteam-eval/tests/test_orch_metrics.py
python redteam-team-optimiser/tests/test_team_opt.py
python redteam-team-optimiser/tests/test_population.py
python redteam-team-optimiser/tests/test_roster.py
python orchestration-research/scripts/litq.py check --skills-root .
```

## Quick start with the optimiser
```bash
cd redteam-team-optimiser
python scripts/team_opt.py lint templates/team.example.yaml
python scripts/team_opt.py lint examples/team.bad.example.yaml
python scripts/team_opt.py attempts --q 0.2 --rho 0.3 --cost-per-attempt 40
python scripts/team_opt.py jury --p 0.7 --r 0.3
python scripts/team_opt.py compose examples/pool.example.yaml --enumerate 3
python scripts/team_opt.py assign examples/fit.example.yaml
python scripts/population.py metagame examples/game.redblue.example.json
python scripts/population.py metagame examples/game.symmetric.example.json
python scripts/population.py monitor examples/monitor/findings.jsonl --runs examples/monitor/runs.jsonl \
  --votes examples/monitor/votes.jsonl --games examples/monitor/games.jsonl
python scripts/roster.py rank --sensitivity
python scripts/roster.py list --role poc-builder --max-vram 400
python scripts/roster.py fit --out fit.yaml && python scripts/team_opt.py assign fit.yaml
```

## Things to know
- **Thresholds are starting heuristics** (for example the miss-correlation cut-off for adding a vendor,
  10% planted bugs, or the monitor's alarm levels). Tune them on your own logs; the skills say where a
  number is a heuristic rather than a published result.
- **Derived results are maths, not measurements.** The optimiser's guarantees hold under stated
  assumptions (isolation until submission, a gate deciding each report). `compose` treats different
  configurations as independent and is therefore optimistic; `orch_metrics.py select` works from
  measured runs and keeps correlated misses.
- **Real models live in one place.** The generic examples use family labels (X, Y, Z, W). The ranked
  roster in `redteam-team-optimiser/reference/open-models.md` (data in `templates/open-models.yaml`) names
  ten licence-cleared open-weight models with download links, licence conditions and hardware needs,
  plus companions and the strong models that are excluded. Its scores are priors from public evidence
  (snapshot 6 December 2026): measure on planted bugs before relying on them, and re-check licences before
  publishing.
- **Linked code has its own licences.** Several research repositories have no licence file (for example
  CRAKEN, Locus, AutoSafeCoder, GPTLens, UTRL at top level); some use copyleft (HackSynth AGPL-3.0,
  FaultLine EPL-2.0) or custom terms (LLMDFA); CAI is archived with mixed MIT and research-only terms.
  Check before reusing any code.
- **Safety.** Test only systems you own or are authorised to test. Report confirmed issues through
  coordinated disclosure.
