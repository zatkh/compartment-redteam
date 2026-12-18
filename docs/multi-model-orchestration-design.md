# Multi-Model Security Orchestration

Status: broader design proposal. A minimal source-only API runner is implemented;
see [the v1 quick start](multi-model-quickstart.md) for its actual JSON configuration,
commands and limits. The YAML, full workflow engine, experiments, trusted gate,
adapters and approval service below remain proposed. The current campaign agent
does not gain delegation, source-upload or runtime permissions from this proposal.

## Decision

Separate **who does the work** from **how work flows** and **what is being tested**:

- A **group** assigns models to reusable roles.
- A **workflow** connects those roles using a small, versioned orchestration preset.
- A **job** selects the target, security scope, group, workflow and limits.
- A **run** records one immutable execution of that job.
- An **experiment** runs alternative groups/workflows on the same job for comparison.

The normal interface is one small YAML file. Advanced configuration can separate
the model registry, roles and groups into files, but neither a custom graph nor a
framework plugin is needed to choose four models and start a source review.

Reuse the existing optimiser and evaluation formats through explicit exporters.
Do not build another roster, scoring system or population optimiser.

## Basis in the Added Docs

| Source | Design consequence |
|---|---|
| [Team-composition research](Agent_Team_Composition_Research.md) | Compare independent portfolios and role pipelines against repeated single-model baselines. Do not assume more models help. |
| [Orchestration overview](../.github/skills/_packs/redteam-orchestration-skills/README.md) | Preserve the design, hunt, evidence-gate, review, archive and evaluation stages. |
| [Team design](../.github/skills/redteam-team-design/SKILL.md) | Schedule bounded hunt units. Keep tightly coupled reasoning together. |
| [Optimiser formats](../.github/skills/redteam-team-optimiser/reference/formats.md) | Compile role assignments to agents/pipelines/units and export compatible logs. |
| [Team optimiser](../.github/skills/redteam-team-optimiser/SKILL.md) | A member is model x role x skills x information view x budget. Measured role fit matters more than a global rank. |
| [Top-ten ranking](Open_Model_Top10_for_Team_Experiments.md) | Use the December 6 roster as selection priors. Benchmark scores are not interchangeable across roles. |
| [Evidence gate](../.github/skills/redteam-evidence-gate/SKILL.md) and [adversarial review](../.github/skills/redteam-adversarial-review/SKILL.md) | Keep claims, criticism and independent reproduction separate. Votes cannot confirm or erase a candidate. |
| [Evaluation](../.github/skills/redteam-eval/SKILL.md) and [tournament](../.github/skills/redteam-tournament/SKILL.md) | Log attempts, failures, budgets, candidate lineage and gate outcomes from the beginning. Defer adaptive selection until measurements exist. |
| [Current architecture](architecture.md), [managed targets](managed-targets.md) | Retain managed acquisition, immutable evidence baselines, schema-v3 cases, partial-coverage reporting and explicit lab approval. |

This proposal reviews the local documents, not the truth of every external model,
benchmark, licence or research claim they cite. Availability, model identities,
role suitability, licence terms and provider policy must be checked before use.
No model is presumed able to find sandbox escapes from its rank alone.

## Minimal User Configuration

Illustrative YAML, not a runnable configuration today. Model aliases resolve
through a local deployment registry; display names are not provider model IDs.

```yaml
schema_version: 1

groups:
  boundary-team:
    code-analysis: [deepseek-flash, glm-flash]
    logic-analysis: [ergo]
    fuzzing: [mimo-flash]

jobs:
  openshell-boundaries:
    target: OpenShell
    group: boundary-team
    workflow: independent-review-v1
    mode: source
    scope:
      families: profile-required
      focus: [authorization, lifecycle, concurrency, composition]
    budget:
      max_input_tokens: 800000
      max_output_tokens: 120000
      max_tool_seconds: 900
      max_wall_seconds: 1800
      max_concurrency: 4
```

This creates four member slots, not four votes: two independent code analysts,
one logic analyst and one fuzzing specialist. The group supplies staffing only;
the workflow supplies dependencies and artifact access.

In `source` mode the fuzzing role reviews existing harnesses and proposes bounded
test plans. It cannot build, install or run a fuzzer. A later lab job can consume
those plans with separate approval. This distinction must be visible in results.

Defaults are versioned and written to the resolved run plan: one attempt per
member/unit, independent submissions, candidate union, no model court, no runtime
gate, and no implicit inference endpoint. Missing inference authorization or an
unresolved deployment blocks execution but not planning. A single exploratory
attempt is allowed; it is not evidence that one group is better.

To change the team, edit the four assignments. To compare teams, reference several
groups in an experiment. To change collaboration, select another workflow without
changing the team or security scope.

## Core Objects

| Object | Required meaning | Owned by |
|---|---|---|
| Model | Stable roster identity and lineage, separate from a deployment | Registry |
| Deployment | Adapter, exact model/checkpoint revision, precision, inference parameters, capacity and source-handling policy | Local operator |
| Role | Versioned task, input/output contracts, method, skills and maximum tool capabilities | Framework |
| Group | Named role-to-model assignments, with optional per-member overrides | User |
| Workflow | Versioned stage dependencies, visibility rules, bounded retries and routing | Framework preset |
| Job | Target and scope plus group/workflow, mode, budget and authorization references | User |
| Run | Resolved plan, baseline, member attempts, events, artifacts and outcomes | Runner |
| Experiment | Fixed job snapshot plus arms, repetitions, ordering and evaluation policy | User/evaluator |

Keep these objects distinct in code. A group can serve many jobs, a model can fill
many roles, and the same job can be compared under several workflows. A member ID
identifies an assignment, not a model: `code-analysis-1` and `code-analysis-2` remain
distinct even when both use the same checkpoint.

### Model Registry and Deployments

Import roster identities, family/lineage, ranking snapshot and licence references
from the existing roster. Keep endpoint bindings and credentials out of public
configurations. Family means documented model lineage, not merely hosting vendor.
Unknown lineage cannot satisfy a cross-family independence requirement.

Each local deployment records:

- Model identity, adapter, endpoint reference and exact resolved checkpoint or API version.
- Tokenizer/context limits, structured-output/tool support, precision and serving stack.
- Sampling parameters, seed support and concurrency or accelerator-memory limits.
- Locally approved role/use restrictions, licence/AUP review reference and date.
- Which source classifications may leave the machine, destination allowlist and retention policy.
- Pricing snapshot or local compute measurement, with unknown cost represented as unknown.

Aliases such as `deepseek-flash`, `glm-flash`, `ergo` and `mimo-flash` are examples
for models named in the ranking. The user must bind them to real deployments.
Never silently substitute another model, use a moving `latest` alias, download
weights or install a serving stack. A provider without an immutable revision can
be used only under an explicitly recorded weaker reproducibility policy.

A registry approval is not legal advice. Restrictive model terms cannot be
overridden by a group flag. Documentation's role exclusions for Ergo, Inkling and
Muse are retained pending review; do not infer PoC permission from availability.

### Roles and Member Overrides

Start with four productive roles and two optional review roles:

| Role | Responsibility | Output | Default capabilities |
|---|---|---|---|
| `code-analysis` | Trace inputs, checks, callers and error paths | Candidate bundle with cited file hashes and counterevidence | Read approved source and metadata |
| `logic-analysis` | Model identities, ownership, state transitions, races and composition | Invariants, transition model and candidate bundle | Read approved source and metadata |
| `fuzzing` | Identify harness gaps, construct plans, interpret approved trial artifacts | Fuzz plan; generated harness patch or trial proposal only when permitted | Source/plan: read only; lab actions separately brokered |
| `boundary-mapping` | Split scope into hunt units and declare cross-component obligations | Versioned scope and interface map | Read approved source and metadata |
| `refutation` | Independently seek a counterexample to a candidate's reasoning | Review bundle, never a final security verdict | Read dossier and permitted source |
| `judging` | Rank disputes and recommend the next discriminating check | Triage recommendation with reasons | Read sealed submissions after collection |

The evidence gate is a trusted service, not a model role. A model can propose a
verification recipe; it cannot mark its own recipe executed or confirmed.

The short group syntax expands to member records. An optional long form supplies
`model`, `perspective`, `method`, `skills`, `view`, `attempts` and budget shares:

```yaml
groups:
  boundary-team:
    code-analysis:
      - model: deepseek-flash
        perspective: untrusted-input-to-enforcement
        method: manual-review
        skills: [sandbox-source-audit, sandbox-system-analysis]
      - model: glm-flash
        perspective: failure-paths-and-bypass-alternatives
        method: manual-review
    logic-analysis: [ergo]
    fuzzing: [mimo-flash]
```

`manual-review` means source reasoning; invoking CodeQL or a model checker is
execution and requires the appropriate authorization. Skills are pinned prompt
and procedure assets, not permission grants. Custom roles must declare schemas,
capability ceilings and admission rules before the runner will accept them.

## Workflow Presets

Do not expose an arbitrary graph language in the first version. Support three
presets whose expanded stages can be previewed:

| Preset | Flow | Intended question |
|---|---|---|
| `independent-review-v1` | Common scope -> independent analysts/planner -> submission barrier -> union -> static evidence checks -> report | Does a portfolio improve source coverage? |
| `hunt-verify-v1` | Independent hunters -> union -> harness/test proposals -> approved independent gate -> report | Does role specialisation improve reproducible yield? |
| `review-court-v1` | Independent hunt -> union -> sealed refutation and defence -> at most one court round -> gate queue -> report | Does criticism improve verification efficiency? |

The example's fuzzing member works independently in the first preset. In
`hunt-verify-v1`, it receives submitted candidates to prepare targeted tests.
That change in information access is part of the treatment, not an invisible
implementation detail. A tightly coupled unit can use one analyst with a larger
budget; it need not be split to fill all roles.

Preset expansion is deterministic:

| Preset | Required slots and unit allocation | Visibility and terminal condition |
|---|---|---|
| `independent-review-v1` | At least one code or logic analyst; each assigned analyst and optional fuzz planner receives every frozen unit, once per configured attempt | Common source view only until all submissions terminate; then union and static gate checks. Source review may finish with reproduction blocked. |
| `hunt-verify-v1` | At least one code/logic analyst per unit and one fuzzing member; analysts receive every unit, fuzzing members receive deduplicated candidates round-robin after submission | Downstream planners see submitted dossiers, not private analyst transcripts. Source mode ends at plans with runtime gate explicitly blocked; lab mode requires gate decisions or recorded blockers. |
| `review-court-v1` | At least one code/logic analyst, a separately declared defence slot, at least one refutation slot and one judging slot; optional fuzz planner follows hunt-verify allocation | Independent defence/refutation receive the same sealed dossier and submit before the judge sees both. One round only; source mode records recommendations, lab mode may enter the approved gate. |

The court-only `defence` slot uses the candidate-defence contract from the imported
review protocol and is never inferred from an analyst assignment. Its model and
family permissions must be explicitly declared before this preset is executable.
For all presets a member timeout/failure is retained, excludes that submission
from downstream inputs, and leaves its units deferred. Continue with surviving
submissions, but never mark the missing coverage complete. Failures of the required
gate or review stage block that stage; they do not become model acceptance.

Thus the short example expands to `code-analysis-1`, `code-analysis-2`,
`logic-analysis-1` and `fuzzing-1` on every unit under independent review.
The solo group is valid with just one code analyst on every unit. V1 deliberately
duplicates unit coverage; later explicit unit assignments may reduce that cost.

For optimiser export, map code-analysis to `hunter`/manual-review, logic-analysis
to `modeller`/manual-review, source fuzzing to `harness-writer`/spec-reading and
approved runtime fuzzing to `harness-writer`/fuzzing. Map boundary-mapping to
`cartographer`, refutation to `refuter`, judging to `judge`, and the trusted gate
to `verifier` with model/family `none`. Preserve the original role in provenance.
Court defence has no direct optimiser role: retain it in a sidecar and report
that export limitation rather than assigning a misleading role.

Compilation rejects missing required roles, unsupported role/mode combinations,
unknown members, cycles, unbounded retries and insufficient budgets. Court roles
require documented family separation from producers and each other as specified
by the preset. A same-family ablation is explicit and labelled non-independent,
not silently accepted as the normal court.

All submitted candidates survive aggregation. Deduplication links evidence for
the same root cause; disagreement is recorded. Neither voting, prioritisation nor
budget exhaustion can turn an untested candidate into a rejected security claim.

## Runner Boundary

Build an explicit orchestration runner alongside the existing helper CLI. Do not
remove `agents: []` or make the campaign agent recursively invoke itself.
The current agent can remain the interactive single-agent source-review path.

The runner has five small components:

1. **Compiler:** validate config, resolve registry/roles/preset, expand members and
  units, apply policy intersections, and produce a preview. Finalisation writes
  the distinct immutable execution plan after source acquisition and hashing.
2. **Scheduler:** execute ready member attempts, enforce budgets/concurrency and
   stop conditions, and persist events. No model schedules unrestricted work.
3. **Model adapters:** `describe`, `invoke` and `cancel` for a pinned deployment.
   Return structured submissions, usage and errors; never unrestricted host tools.
4. **Tool broker and gate:** independently authorize each action and record raw
   observations. Gate identity, harnesses and acceptance rules are hash-pinned.
5. **Result store and renderer:** validate artifacts, retain provenance, export
   existing metrics formats, and render local Markdown/JSON results.

Start with one provider-neutral local inference adapter, one approved hosted
adapter, and a fixture adapter for offline tests. Validate structured responses
against schemas regardless of provider promises. Never execute commands emitted
by a model directly. Bind tool IDs to reviewed implementations with validated
arguments, paths, deadlines and output limits; do not add a generic shell tool.

Model tool calls return to the broker; only the scheduler can request another
model step. Cap steps, output bytes, tool calls and repair attempts. A malformed
submission is a failed attempt with retained raw output, not a reason to run
unbounded self-repair. Do not collect hidden chain-of-thought; record submissions,
cited evidence, tool activity and concise decision rationales.

### Scope, Acquisition and Isolation

Resolve the latest requested target once when preparing a new job, using the
managed acquisition path under `bin/<target-id>/`. Freeze that revision for all
arms and repetitions. Never refresh between members or on resume. Include source
and submodule manifests, prompt/skill versions, KB snapshot, model deployments,
tool versions and oracle configuration in the plan hash.

Every member receives a separately materialised, read-only view derived from that
baseline and a private writable artifact directory. Untrusted target instructions
cannot grant capabilities. Keep other submissions, comparison-arm artifacts,
sealed fixture manifests, credentials and gate implementation out of its view.
The gate controls evidence release after the submission barrier.

A shared directory plus prompt instructions is not isolation. Source discovery
tools must be confined to the supplied view; execution workers need an actual
disposable process/container/VM boundary appropriate to the target. Without the
required broker or isolation backend, execution is blocked, not downgraded to
unrestricted local commands. Concurrent cleanup cannot remove leased baselines.

### Authorization and Budgets

Effective capabilities are the intersection of job approval, mode, role ceiling,
deployment policy and tool policy. No configuration field, model judge, guard
classifier or target file can expand that intersection.

Inference is a separate authorization from target execution: local inference uses
compute; hosted inference can spend money and disclose source. Planning is local
and side-effect free except its own artifacts. Running requires reviewed endpoint,
source-disclosure and spending approvals. Secrets are resolved by the runner from
local secret references and are never sent as member context or stored in logs.

All inference and runtime grants use a trusted approval envelope bound to the
final execution-plan hash, source-view digest/classification, target, deployments,
destinations, permitted disclosures/actions, limits and expiry. The broker checks
the envelope before each model dispatch or tool action. A changed source view or
hosted endpoint requires renewed approval before any transmission. These grants
are separate capabilities; approval of inference never authorizes target tools.

Runtime approval references must additionally bind the
environment, actions, endpoints, quotas, expiry and cleanup owner. They come from
a trusted approval channel, not a user-editable `runtime_approved: true` field.
Changing a group, workflow or runtime action invalidates the relevant approval.

Reserve budget before dispatch. Include failed calls, retries, judges, gate work,
tools and cleanup in accounting. Enforce input/output token, wall-time, tool-time,
per-deployment capacity and approved monetary/compute ceilings. Abort new dispatch
before overspending; cancel active work where possible. If a provider cannot bound
or cancel charges, disclose and reserve the maximum allowed in-flight exposure.
Unknown pricing cannot bypass a requested dollar ceiling. Cleanup has reserved
resources even after the analysis budget is exhausted.

## Jobs and Experiments

A job's scope is security work, not a free-form instruction to attack a product.
Represent hunt units as target-qualified layer/interface/violated-assumption cells,
with profile families, entry paths, invariants, exclusions and all nine current
systems-analysis obligations. Store custom prose as context, not executable policy.
Preparation can propose units, but scope is frozen before comparative execution.

An experiment reuses a job with its group/workflow replaced by each arm:

```yaml
experiments:
  openshell-team-shapes:
    job: openshell-boundaries
    arms:
      solo:
        group: solo-deepseek
        workflow: independent-review-v1
      mixed:
        group: boundary-team
        workflow: independent-review-v1
      pipeline:
        group: boundary-team
        workflow: hunt-verify-v1
    seeds: [11, 23, 37, 41, 53]
    order: randomized-blocks
    budget_policy: equal-per-arm
    fixture_suite: sandbox-boundaries-heldout-v1
```

`solo-deepseek` is another user-defined group, not a magic model selection rule.
Give its single analyst repeated independent attempts within the same total arm
budget. Use a preselected best-single baseline, not the retrospective winner.
The example fixture suite is an unresolved local reference until registered.
Planted-bug execution requires lab approval; source-only experiments cannot claim
runtime recall or confirmed yield. A blocked runtime stage in one arm is not a
zero-yield completed trial comparable to a fully executed arm.

Use the same frozen targets, unit set, fixture version, gate policy and total
resource limits for each arm/seed block. Budget is shared among members, not
multiplied by headcount. Randomise order to reduce load and provider drift effects.
Provider seeds are best-effort, not a promise of deterministic inference.
Log deviations and failures; never drop expensive or unsuccessful runs.

Separate tuning fixtures from a sealed held-out evaluation suite. Hunters cannot
access expected answers. Only the evaluator maps findings to planted bug IDs.
Changing roles, prompts or models after inspecting held-out results creates an
exploratory experiment requiring a fresh held-out evaluation for adoption claims.

## Results and Evidence

Write all run-specific data under ignored `reports/`, not the public docs tree:

```text
reports/<run-id>/
  plan.preview.json
  plan.resolved.json
  ledger.json
  events.jsonl
  members/<member-id>/<unit-id>/<attempt-id>/submission.json
  members/<member-id>/<unit-id>/<attempt-id>/artifacts/
  candidates.jsonl
  gate/decisions.jsonl
  exports/findings.jsonl
  exports/runs.jsonl
  exports/votes.jsonl
  <target-id>/cases.json
  <target-id>/report.md
  summary.md
reports/experiments/<experiment-id>/
  experiment.resolved.json
  runs.json
  comparison.json
  comparison.md
```

Gate artifacts are stored with gate-only access while work is active. Sensitive
raw payloads and PoCs stay in an approved private artifact store referenced by
digest, not public files. Git-ignore is not confidentiality or access control.

### Submission and Candidate Contracts

A member submission contains its run/member/unit/attempt IDs, input-view digest,
scope reviewed, coverage gaps, candidates, counterevidence, unique observations
and next discriminating checks. Candidate fields extend rather than replace the
current case contract: boundary, attacker authority, invariant, trigger, source
references and hashes, nearest tests, controls and reproducibility recipe.

The store assigns immutable candidate IDs. A separate deduplication index proposes
root-cause clusters scoped by target, revision, configuration, boundary and
invariant. Keep aliases, all original submissions and merge/split history. Do not
deduplicate by title or CWE alone. Credit tracks discovery and later verification
contributions separately; reviewing a disclosed candidate is not an independent find.

Gate decisions cite immutable candidate versions and raw evidence digests. Export
current schema-v3 cases through a validating projection. Keep model/team provenance
in a sidecar; the current analysis-obligation field named `model` describes a
security model, not the inference model and must not be repurposed.

### Two Independent Axes

- **Execution state:** queued, running, submitted, failed, timed-out, cancelled or blocked.
- **Evidence/coverage:** source support, reproduction, verdict, and partial/complete scope.

E0-E4 is additional evidence metadata, not a replacement for existing case status,
verdict or execution type. Members submit `claimed_level`; trusted decisions assign
accepted levels. E0 is a hypothesis and E1 is located source support. E2 requires
qualifying executable static evidence (such as a reproducible dataflow query or
checked model counterexample) rerun by the authorized gate under the imported
gate contract. Persuasive source reasoning alone remains E1. If execution is not
authorized, E2 verification is pending, not implicitly granted by an exporter.
Only an approved independent gate can assign E3 reproduction or E4 demonstrated
impact. Use the evidence-gate's configured oracle and controls; record every trial
and denominator, including failed attempts. A model checker result does not by
itself reproduce a bug in the target. Source-supported findings remain visible
even when runtime confirmation is blocked.

### What the User Sees

First deliver Markdown and machine-readable JSON, not a new dashboard. A comparison
table should make missing evidence and failed jobs as visible as successes:

| Arm | Runs complete/blocked/failed | Declared scope reviewed/deferred | Distinct E1/E2 candidates | Distinct E3+ bugs | Planted recall | Candidate confirmation rate | Tokens/cost | Wall time |
|---|---|---|---|---|---|---|---|---|
| solo | measured | measured | measured | measured or not evaluated | measured or N/A | measured or N/A | measured/unknown | measured |
| mixed | measured | measured | measured | measured or not evaluated | measured or N/A | measured or N/A | measured/unknown | measured |
| pipeline | measured | measured | measured | measured or not evaluated | measured or N/A | measured or N/A | measured/unknown | measured |

Each cell links to member submissions, case evidence, gate decisions and cost
records. The per-role view shows candidates uniquely found, corroboration,
verification contributions, overlap, gaps and blockers. The security report remains
organised by target and boundary, not by which model made the strongest claim.

Metric contracts are explicit:

| Metric | Denominator and unknown-state policy |
|---|---|
| Declared scope completion | Reviewed units/obligations divided by the frozen required set; self-reported completion is not certified reasoning quality |
| Candidate confirmation rate | Confirmed unique candidates divided by confirmed plus explicitly refuted unique candidates; blocked/pending are not negative labels |
| Adjudication fraction | Decided unique candidates divided by all submitted unique candidates; always shown next to confirmation rate |
| Planted recall | Gate-matched planted bugs found divided by the sealed eligible suite; incomplete attempts remain visible and are not silently dropped |
| Gate accuracy | Correct decisions on independently labelled positive/negative controls; unavailable without those labels |
| Cost and yield | All attempted analysis/review/gate costs included; unknown cost blocks cost-normalised comparisons; failures remain in intention-to-run summaries |

A comparison is incomplete when an arm cannot execute its prescribed treatment.
Do not treat blocked attempts as completed zero-yield hunts. Report paired complete
blocks separately from all-attempt resource/failure summaries and disclose exclusions.
Optional source-review quality scores require a predeclared blinded human rubric;
otherwise report artifacts and coverage declarations without a quality score.

For source runs compare coverage, candidate overlap and review quality, explicitly
not confirmed bug yield. For approved lab benchmarks compare severity-weighted
distinct E3+ findings at equal budget, planted recall and precision, with confidence
intervals across paired target/seed blocks. Keep severity weights fixed beforehand.
Exclude planted bugs from real-target findings. Zero confirmed findings makes
cost-per-confirmed undefined, not zero. Unknown denominators yield N/A, not 0%.

Require at least three seeds (five preferred) and a budget-matched baseline before
claiming a team improves security analysis. Report miss correlation only when the
same labelled bug opportunities were actually evaluated. Real-world undiscovered
bugs are not a known recall denominator. Population estimates and optimiser priors
remain explicitly assumption-dependent, not a completeness certificate.

## Proposed Commands

These are the intended user interface, not currently available CLI commands:

```sh
node compartment-redteam.mjs team validate security-teams.yaml
node compartment-redteam.mjs team plan security-teams.yaml --job openshell-boundaries
node compartment-redteam.mjs team run reports/<run-id>/plan.preview.json
node compartment-redteam.mjs team resume <run-id>
node compartment-redteam.mjs team results <run-id>
node compartment-redteam.mjs team compare security-teams.yaml --experiment openshell-team-shapes
```

`plan` writes `plan.preview.json` and shows proposed members, unit assignments,
stage visibility, deployments, resource reservations and required approvals.
It does not clone, call models or run tools. Baseline-dependent scope remains
provisional. The `run` command accepts that preview, acquires/finalises the baseline
under explicit source-acquisition authority, then writes a new `plan.resolved.json`
with full source-view hashes and final units. It requires approval of this final
execution plan before inference or execution. Preview and final hashes are distinct.
The lifecycle is preview -> baseline-finalised -> approved -> executing; the
approved artifact is never overwritten. Source changes during finalisation produce
a different hash and require a new grant. No inference is used to finalise scope
without its own separately scoped approval.
`compare` first plans all arms and awaits authorization; it is not an approval
bypass. Results are readable without endpoints, credentials or Python tooling.

Persist state transitions with an append-only event journal, atomic artifacts and
attempt IDs. Resume only against the same locked configuration and baseline.
Completed submissions are reused. An interrupted provider call with unknown billing
or tool outcome is marked uncertain and reconciled before retry, not assumed free
or unexecuted. Repeated dispatch has explicit idempotency/retry policy. Stop cancels
new work, preserves evidence and completes required cleanup.

## Existing Tool Integration

The orchestration skills are installed under `.github/skills/` (`redteam-*` and
`orchestration-research`); their scripts are reference tooling, not a scheduler.

Export a resolved group/job to `team_opt.py lint` units, pipelines, agents and
protocol fields. Surface incompatibilities rather than inventing fit scores,
reviewers or licences. Normal source exploration can proceed with documented
warnings; a controlled experiment must meet its declared baseline/evidence rules.

Export findings/runs/votes using the bundled JSON schemas and an explicit adapter
version. Preserve attempted runs with no findings, full model revision/precision,
method, costs and independent-discovery lineage. Test exports against the existing
metrics readers before relying on them. Integrate `orch_metrics.py` for measured
summary, credit and correlation only where their metric semantics match the
contracts above. Schema-valid exports alone are insufficient: readers that default
missing cost to zero or ignore completion status must not generate authoritative
comparisons from incomplete data. Preserve raw records and report the unsupported
metric instead. Treat unavailable Python/PyYAML as an optional
analysis blocker, not permission to install packages or discard raw results.

Roster ranking, composition suggestions, court heuristics and population alarms
are advisory. They never alter a running approved plan. Defer tournaments, online
bandits, automatic team replacement, training, a web UI and arbitrary workflow
graphs until fixed-group experiments establish useful measurements.

## Implementation Sequence and Acceptance

1. **Configuration and offline preview:** versioned schemas, roster references,
   role defaults, three presets, deterministic plan expansion and fixture adapter.
   Accept when the four-model example expands predictably and changing groups
   does not change scope; invalid references and unsafe capabilities fail closed.
2. **Source runner:** brokered source views, adapter invocation, budgets, journaling,
   cancellation/resume, schema-v3 projection and Markdown/JSON reporting. Accept
   when two independent source members cannot read each other's artifacts and an
   interrupted run resumes without silently repeating completed work.
3. **Controlled comparisons:** pinned suites, paired seeds, single-model baseline,
   schema-compatible metric exports and holdout sealing. Accept when a synthetic
   known-results fixture produces exact expected deduplication, credit, recall,
   costs and N/A states. Do not use real findings as test fixtures.
4. **Approved lab gate:** disposable execution backend, harness provenance,
   action-bound approvals, clean trials and cleanup. Accept when denied or expired
   approval prevents all builds/fuzzing, and only independent observed trials can
   promote evidence to E3/E4.

Required regression checks include source-injection attempts, forged approvals,
path escapes, output/schema abuse, endpoint disclosure restrictions, missing model
revisions, provider timeouts/unknown costs, retry budget exhaustion, cancelled tools,
family conflicts, cross-arm leakage, duplicate root causes, gate disagreement,
baseline changes and failed cleanup. Framework tests must never discover tests
inside `bin/` or execute target code.

The first implementation should therefore be a **config compiler plus fixture
runner and local results**, followed by real source adapters. This tests the
abstraction without committing to a provider, model roster winner or expensive
multi-agent runtime before comparative evidence exists.