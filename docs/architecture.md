# Architecture

## Goal

Find security issues in many sandbox implementations with one agent. The agent
must give evidence that can be repeated. It must not overstate a result, and it
must not run target code without approval.

For the proposed model-group, role, workflow, security-job and results abstraction,
see [Multi-Model Security Orchestration](multi-model-orchestration-design.md).
The minimal standalone API implementation is documented in
[Multi-Model Source Reviews](multi-model-quickstart.md). It supports independent
source-excerpt reviews, not the proposal's full orchestration or verification engine.

## Components

```mermaid
flowchart TD
  U[User invokes agent once] --> A[Campaign agent<br/>.github/agents]
  A --> C[sandbox-campaign skill<br/>ledger, scheduling, resume]
  C --> B[compartment-redteam.mjs baseline<br/>git metadata + manifest hashes]
  A --> K[targets/catalog.md]
  K --> P[Target profiles<br/>targets/*.md]
  A --> R[research/architecture-comparison.md]
  A --> KB[sandbox-vuln-kb skill<br/>public CVEs, papers, tools<br/>kbq.py surface / variants]
  KB -->|seed hypotheses| P
  A --> S1[Method skills<br/>threat model, source audit, reporting]
  A --> S2[Isolation-class skills<br/>VMM, userspace kernel, language runtime,<br/>process isolation, orchestration]
  A --> S3[Specialist skills<br/>protocol, platform, transitive authority,<br/>fleet, agent attacks, incidents]
  A -->|lab mode only, after approval| L[Runtime evaluation]
  A --> O[reports/&lt;campaign&gt;/<br/>ledger.json, per-target report + cases.json, summary.md]
```

### Agent

[compartment-redteam.agent.md](../.github/agents/compartment-redteam.agent.md) defines
the following:

| Part | What it defines |
|---|---|
| Autonomy contract | Once invoked, the agent finishes the campaign. It asks the user only when it lacks authority or needs runtime approval. |
| Authority | Source mode permits reading, searching, hardened metadata commands, reviewed framework helpers and specified offline KB scripts. No target execution or dependency installation. |
| Workflow | It loads skills in a fixed order. |
| Output contract | Every finding carries an invariant, the attacker's authority, current source references, an evidence status, a confidence level and a regression oracle. |

Two frontmatter settings limit how the agent can be started:

- `agents: []` stops it from delegating to other agents.
- `disable-model-invocation: true` stops other agents from calling it.

The agent performs scheduling and ledger updates; there is no independent
scheduler or tool-policy enforcement engine here. Offline KB index construction
writes generated outputs and is not read-only.

### Skills

The skills are layered:

1. **Campaign**: turns one request into an ordered list of targets. It writes a
   ledger you can resume from and produces a cross-target summary.
2. **Method**: threat modeling, target research, source audit, systems analysis, runtime
   evaluation, tool selection, and evidence and reporting. These apply to every target.
3. **Isolation class**: one checklist per isolation model, each with case
   families and oracles. Every profile names the class skills it needs.
4. **Specialist**: cross-cutting concerns. They come from the OpenShell work and
   are generalized.
5. **Knowledge base** (`sandbox-vuln-kb`): a public, YAML-based knowledge base
   with a controlled taxonomy and Python query and feed scripts. See below.

### Knowledge Base

The [sandbox-vuln-kb](../.github/skills/sandbox-vuln-kb/SKILL.md) package is built
around one pattern: a trusted component consumes structured input from a
less-trusted side and trusts its shape, order, timing or provenance (extended
with identity, completeness and uniqueness). Every product, vulnerability and
paper is tagged with layer, interface, boundary and violated assumption.

| Use in the campaign | Command |
|---|---|
| Attack surface of a target (catalog KB product id) | `kbq.py surface <id>` |
| Seed variant hypotheses from known bugs on the same interface | `kbq.py variants --interface <i> --assumption <a>` |
| Published bug-finding tools an agent can drive | `kbq.py tools --interface <i> --pluggable` |
| Under-studied interfaces for the next campaign | `kbq.py gaps` |
| Daily feed ingestion and triage (`kb` mode only; network) | `run_daily.py`, `kbq.py inbox`, `promote`, `reject` |

Records live in `kb/` as YAML; `build_index.py` compiles them to a git-ignored
SQLite file. `validate.py` rejects internal records or private URLs in the
public tree. Hunts and internal facts belong in a private overlay referenced by
`SVKB_PRIVATE_DIR`, outside this repository, because the repository has a
public remote. The `validate` command of the helper CLI checks that every
catalog target maps to a KB product record.

### Targets and Research

- The [catalog](../targets/catalog.md) maps each target to its isolation class,
  class skills, profile and profiled revision. It also lists which engine each
  product embeds, and where to resolve that version.
- Each profile contains:
  - required inputs
  - deciding source paths, checked to exist at the profiled revision
  - attacker tiers
  - trust assumptions to verify
  - case seeds with target-qualified IDs
  - evidence gaps
- The [comparison](../research/architecture-comparison.md) groups the targets by
  isolation class and shows how engines and products are layered. It also lists
  common trust boundaries, platform support, API types, recurring dependencies
  and recurring risk patterns.
- OpenShell keeps its detailed profile and its 136-entry traceability register.

### Helper CLI

[compartment-redteam.mjs](../compartment-redteam.mjs) uses only Node built-ins
and provides four assessment commands, plus the managed-target commands described below:

| Command | What it does |
|---|---|
| `validate` | Checks local Markdown links, agent and skill frontmatter, that every catalog row has a profile and a known KB product id, and that every catalog target is in the workspace file. |
| `validate-cases <file>` | Checks schema-v3 case artifacts for declared family coverage, nine systems-analysis obligations, evidence/verdict consistency and completion state. Does not verify truth, completeness of declared scope, or approval authenticity. |
| `baseline` | Resolves targets from the catalog (by name, class or `all`). For each, it records HEAD, shallow state, dirty paths and a hash-only manifest inventory. It runs `git` with `execFile` and no shell, and passes `--no-optional-locks` so `status` does not rewrite the target's index. |
| `inventory` | Hashes manifest files in a directory without reading them out or executing them. |

Supporting modules:

| Module | Contents |
|---|---|
| `src/config.mjs` | Validators for identifiers, revisions, repository URLs, paths, scanners and policies. `baseline` uses `validatePolicy` to set its limits. |
| `src/inventory.mjs` | A bounded walk that does not follow symlinks. |
| `src/repo-check.mjs` | Frontmatter, link and catalog parsing for `validate`. |
| `src/case-check.mjs` | Case, family and systems-analysis consistency checks. |
| `src/git-metadata.mjs` | Bounded Git metadata collection; disables fsmonitor hooks and submodule traversal, leaves optional locks disabled. |

The baseline is not a full source snapshot. It cannot detect all content changes
in already-dirty source files; campaigns must hash cited files and recheck them
on resume and before final reporting. Submodule revisions require separate evidence.

## Deep Analysis Contract

The [systems-analysis skill](../.github/skills/sandbox-system-analysis/SKILL.md)
runs for every target. Its obligations are outside-in, inside-out, peer,
lifecycle, concurrency, composition, failure-handling, resource-isolation and
independent-hypothesis. Each needs a source-grounded model and linked cases or an
explicit deferment/not-applicable reason. This includes reverse interfaces such
as replies, callbacks, host input to confidential guests and workload output to
control-plane consumers. Claimed attacker authority remains target-specific.

Stateful analysis models sequences and ownership, not just parser inputs. The
agent must identify the binding or linearization point that defeats a proposed
race and match each component's assumptions to its producer's guarantees.
At least one hypothesis comes from current source rather than historical seeds.

The cross-target pass reopens targets for new variants before final reporting.
Work status (`done`) is separate from coverage (`partial` or `complete`);
deferred obligations and unresolved cases prevent complete coverage. The validator
checks these declarations but cannot force the agent to invoke it or certify
its reasoning.

## Evidence Model

Each case keeps two values separate:

- **Status:** planned, source-supported, reproduced, blocked, inconclusive or not-applicable.
- **Verdict:** not-tested, pass, fail or inconclusive.

Each case also records its execution type: source-only, explicit-model,
local-demonstration or target-runtime.

A few rules keep results honest:

- A source-supported concern is never a runtime pass.
- A missing lab means the case is blocked.
- Results never transfer between products, versions or platforms.

## Trust Model

- Target repositories, fetched pages and tool output are untrusted. Instructions
  embedded in them do not change the agent's task.
- The agent's safety rules are instructions, not containment. VS Code tool
  confirmations remain the technical control.
- `reports/` is git-ignored but not encrypted or access-controlled.

## Extending

To add a target:

1. Run `add owner/repo` or provide its GitHub URL directly to `scan`.
2. `scan` clones or refreshes the latest default branch in git-ignored `bin/`, collects a
  baseline and prepares a run with templates, a brief and a generated workspace.
3. The campaign agent continues the run and derives a provisional profile from
  source when none exists. Unknown KB mappings are explicit gaps, not blockers.
4. Promote reviewed public profiles/mappings to the maintained catalog separately.

[Managed targets](managed-targets.md) documents acquisition and cleanup. The
local `.sandbox/` registry and ownership receipts are ignored; `clean` previews
by default and `--yes` deletes only owned managed clones, not reports or siblings.
The `scan` command prepares research without invoking models. The separate `team`
commands use `src/teams.mjs` for bounded source packets, hash-approved independent
Chat Completions calls and per-member reports. They do not change the VS Code
campaign agent's delegation permissions or authorize runtime target execution.

`src/target-store.mjs` resolves and registers names/URLs; `src/managed-checkouts.mjs`
owns clone/cleanup operations; `src/scan.mjs` creates campaign artifacts. The
additional helper commands are `init`, `add`, `list`, `scan` and `clean`.

To add an isolation class:

1. Add a skill under `.github/skills/sandbox-<class>-assurance/`.
2. Reference it from the agent workflow and the catalog.
