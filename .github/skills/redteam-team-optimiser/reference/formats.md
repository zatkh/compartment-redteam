# Input formats

All inputs are YAML or JSON (JSON Lines for logs). Examples: `../templates/team.example.yaml`,
`../examples/`. Field names in `code`; values in *italics* are enumerations.

## 1. Run plan (`team_opt.py lint`)
Schema: `../templates/team.schema.json`.

| Key | Fields | Read by rules |
|---|---|---|
| `name` | Plan name | |
| `budget` | `total`; `baseline_share` (best-single x k arm, 0.10-0.20); `planted_share` (0.05-0.20) | T01, T02, T26 |
| `notes` | Free text; record here why an accepted warning does not apply | |
| `agents[]` (top level, optional) | Shared agents outside pipelines, such as the verifier, triage, refuter and judge; same fields as pipeline agents | T06, T07 |
| `units[]` | `id` (cell: layer\|interface\|assumption), `product`, `kind` (*wide* \| *deep*), `prior`, `value` | T12, T13, T15, T24 |
| `pipelines[]` | `id`, `units`, `attempts`, `perspective`, `boundary_spanning`, `view`, `budget`, `agents[]` | T11-T16, T19, T24, T26 |
| `agents[]` | `id`, `role`, `model`, `family`, `tier`, `kind` (*reasoning* \| *instruct* \| *code*), `method`, `skills`, `tools`, optional `persona` | T06-T11, T16, T17, T25, T28 |
| `protocol` | `isolation_until_submit`; `share` (*artefacts* \| *opinions* \| *full* \| *none*); `cells` {`size_max`, `cross_links`}; `debate_rounds`; `deliberation` (agent ids); `aggregation` (*union* \| *weighted* \| *majority* \| *unanimous*); `acceptance` {`gate`, `clean_repro`, `judge_family_policy`}; `hidden_profile_listing`; `escalation` | T03-T05, T07, T17-T19 |
| `review` | `panel` {`size`, `families`, `weights`, `assumed_accuracy`, `assumed_error_correlation`}; `refuter_family_policy` | T07, T20, T28 |
| `competition` (optional) | `red_cells`, `deep_target_cells`, `blue`, `archive` {`hall_of_fame`, `pareto`}, `ranking` (*elo* \| *average* \| *nash-averaging* \| *alpha-rank*), `success_band`, `overseer` (*independent* \| *participant* \| *none*) | T21 |
| `online` | `selector`, `exploration_floor`, `escalate_on_near_miss` | T22 |
| `logging` | `findings`, `runs`, `votes` (paths) | T23 |
| `evaluation` | `baseline`, `heldout_split`, `seeds` | T27 |

- **Roles:** *planner*, *hunter*, *poc-builder*, *harness-writer*, *modeller*, *cartographer* (producers);
  *verifier*, *refuter*, *judge*, *triage*, *blue*. A verifier may be a non-LLM gate operator
  (`model`/`family`: `none`).
- **Methods:** *fuzzing*, *static-analysis*, *model-checking*, *spec-reading*, *differential*,
  *symbolic*, *manual-review*, *invariant-monitoring*.
- **Skills:** a name, or `{name, verified, self_written}`.
- **Tiers:** integers, higher is stronger; compare models of similar capability only.

## 2. Candidate pool (`team_opt.py compose`)
| Key | Fields |
|---|---|
| `budget` | Total budget (overridden by `--budget`) |
| `cells[]` | `id`, `prior` (P(cell holds a findable bug)), `value` (severity weight) |
| `candidates[]` | `id`; `cost` per attempt; `max_copies`; `groups` (labels such as `hunter`, `family:X`, `method:fuzzing`); `rho` (correlation between repeated attempts, 0 = independent); `detect` {cell: P(find per attempt if a bug is there)} |
| `quotas` | {group: max copies} |

Seed `detect` from planted-bug recall per configuration (`orch_metrics.py summary`) and `rho` from
`team_opt.py attempts --findings --runs --config`.

## 3. Model-role fit (`team_opt.py assign`)
| Key | Fields |
|---|---|
| `roles[]` | `id`, `slots`, `group` (*producer* \| *reviewer*) |
| `models[]` | `id`, `family`, `tier`, `max_slots` |
| `fit` | {model: {role: score}}; a missing entry means "not allowed in that role". Use measured role success on planted bugs |
| `tier_gap` | Largest tier difference allowed among producers |
| `reviewer_family_policy` | *different-from-producer* keeps reviewer families disjoint from producer families |
| `skills` | `cap`; `required`; `catalogue[]` {`name`, `roles`, `utility`, `self_written`, `verified`}; `conflicts` (pairs) |

## 4. Games (`population.py metagame`)
- **Red vs blue:** `{"type": "red-blue", "rows": [red configs], "cols": [blue configs],
  "payoff": [[red success rate]], "plays": n}`.
- **Agent vs agent:** `{"type": "symmetric", "players": [...], "win_rate": [[P(i beats j)]],
  "plays": n or matrix}`.
- Both may carry a `description`, which the tool ignores. `--json` output gives the value, mixtures,
  gaps, actions and (symmetric) Nash-averaged and Bradley-Terry ratings, Kendall tau and cyclic triples.

## 5. Logs (`population.py monitor`)
Findings and runs follow `../../redteam-eval/templates/findings.schema.json` and `runs.schema.json`.
The monitor also reads these optional fields:

| Log | Field | Used by |
|---|---|---|
| findings | `method` | M15 (common-mode failure) |
| findings | `claimed_level` (0-4, before the gate) | M10 (verifier gaming) |
| findings | `planted_negative` (sealed decoy) | M10 |
| findings | `unique_evidence`, `addressed` | M14 (hidden profiles) |
| findings | `votes[].initial_vote` (before seeing peers) | M14 (conformity) |
| runs | `round`, `status` (*ok* \| *crash* \| *oom* \| *timeout* \| *error*) | M04, M11, M13 |
| runs | `members[].method`, `members[].tier` | M12, M15 |
| games (JSON Lines) | `round`, `red`, `blue`, `red_success`, `plays`, `red_archived`, `blue_promoted`, `swap`, `baseline_success` | M01-M04, M08 |

Votes can also come from a separate file (`--votes`), one finding per line with a `votes` list.

`monitor --json` returns `{window, counts, alarms, checks}`; `--list-checks --json` returns the check
catalogue used to generate `pathologies.md`.

## 6. Model roster (`roster.py`, `templates/open-models.yaml`)
| Key | Fields |
|---|---|
| `snapshot` | Date the evidence and licences were checked |
| `scoring` | `weights` (capability, security, efficiency, licence); `security_mix` (independent, self_reported); `efficiency_mix` (active, footprint); `missing` (percentile used for a missing signal); `licence_scores` per licence class; `tiers` (capability thresholds for tiers 3 and 2); `portfolio` (`size`, `max_per_family`); `sensitivity` (named weight sets) |
| `evidence_sources` | Label and URL for each evidence key |
| `models[]` | `id`, `name`, `maker`, `family` (fine-tunes keep the base family), `kind` (*general* \| *specialist*), `scored` (false keeps a model out of the ranking), `released`, `total_b`, `active_b`, `footprint_gb` (smallest official checkpoint), `precision`, `context`, `modalities`, `roles` (specialists) |
| `models[].licence` | `name`; `class` (*open*, *open-aup*, *conditional*, *conditional-strict*, *not-cleared*); `status` (*cleared*, *conditional*, *not-cleared*, *unavailable*); `aup_restricts_exploit_code`; `gated`; `conditions` (plain text) |
| `models[].links` | `weights`, `licence`, `card` or `paper` (HTTPS) |
| `models[].evidence` | `aa_index`, `benchleader`, `cwe_bench_v2`, `cybergym_self`, `gov_top_open`; any may be missing |

`roster.py fit` and `roster.py pool` write sections 3 and 2 from the picks; their numbers are priors.

