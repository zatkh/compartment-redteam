---
name: orchestration-research
user-invocable: false
description: >
  Evidence base of public research on multi-agent and multi-model LLM orchestration for security
  analysis: single agent vs teams, assigning models to roles, mixing vendors and correlated errors,
  debate vs voting, learned orchestration, failure modes, exploitation and CTF agent teams, AIxCC
  systems, LLM plus fuzzing, static analysis and TLA+, adversarial review courts, red-vs-blue
  co-evolution, self-play and AI control, plus the theory of team composition (cooperative game theory and
  Shapley credit, team formation, submodular selection, social choice, ensembles, portfolios, contests,
  optimal search, bandits, multi-agent learning, co-evolution, quality-diversity, ensemble fuzzing).
  Each record has the link, code repository and licence status,
  key numbers, caveat and what it means for a sandbox red team. Use it to justify or challenge a
  team-design choice, to cite evidence in a design note, or to add newly published work.
---

# Orchestration evidence base

Records live in `data/works/*.yaml` (one list per area); topics are in `data/topics.yaml`.
`reference/bibliography.md` is generated from them. The other red-team skills cite records by id in
backticks (for example `x-mas-2025`); `litq.py check` fails if a cited id is missing.

## Commands
| Need | Command |
|---|---|
| Find evidence | `python scripts/litq.py search "planner executor"` (all words must match) |
| Read one record | `python scripts/litq.py show d-cipher-2025` |
| Browse an area | `python scripts/litq.py list --topic adv-review` |
| What is weakly supported | `python scripts/litq.py list --unverified` or `--no-code` |
| Area counts | `python scripts/litq.py topics` |
| Rebuild the readable bibliography | `python scripts/litq.py render --out reference/bibliography.md` |
| Lint records and cited ids | `python scripts/litq.py check` |

Add `--json` before the command for machine-readable output.

## Rules for using the evidence
1. **Quote numbers with their conditions.** Say what was compared, on what benchmark, at what budget,
   and give the caveat (for example: D-CIPHER's 13.0% vs 19.0% is on NYU CTF Bench only).
2. **Absolute vs relative.** Several papers report relative gains (GPTSwarm, PurpCode); say which.
3. **Budget-matched or not.** Most multi-agent gains are not compute-matched; flag that.
4. **Vendor and model names.** Records describe models by role and size where the vendor does not
   matter. Keep it that way in shared documents.
5. **Unverified stays labelled.** If a record has `verified: false` or a caveat about a secondary
   source, say so wherever you use it.
6. **No conclusions the sources do not state.** Mark your own inferences as inferences.

## Adding a record (weekly)
Search arXiv, Semantic Scholar and vendor security blogs for new work on multi-agent vulnerability
discovery, adversarial review, LLM plus fuzzing or formal methods, and model-mixing studies. For each
relevant item add an entry, run `check`, then `render`.

### Record format
| Field | Required | Meaning |
|---|---|---|
| `id` | yes | `shortname-YYYY`, lower case, unique |
| `title`, `who`, `year`, `venue` | title, year | Citation; `who` is authors and affiliations, shortened |
| `url` | yes | Primary link (arXiv, DOI, proceedings or the vendor's own post) |
| `repo`, `repo_status` | no | `owner/name` on GitHub (or a full URL); status says how it was confirmed and the licence |
| `topic` | yes | A code from `data/topics.yaml` |
| `finding` | yes | What it did and the key numbers, in your own words |
| `unique` | no | What is distinctive about it, with its key result |
| `caveat` | no | Main limitation or dispute |
| `maps` | yes | What it means for the sandbox red team |
| `verified` | yes | `true` only if the key claim was checked against a primary source |

Summaries are written in our own words; at most one short quote per source.

## Files
| Path | What |
|---|---|
| `data/works/*.yaml` | The records |
| `data/topics.yaml` | Topic codes and descriptions |
| `reference/bibliography.md` | Generated, readable bibliography with links |
| `scripts/litq.py` | Search, show, list, render, check |
