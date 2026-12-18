# compartment-redteam

A framework for finding logic and systemic trust-boundary vulnerabilities in
isolation compartments: process and container sandboxes, VMs and microVMs,
userspace kernels, TEEs, language runtimes and in-process compartments,
including their AI-agent and browser deployments. The core pattern it hunts is a
trusted component that consumes input from a less-trusted side and trusts its
shape, order, timing, provenance, identity, completeness or uniqueness.

It has two analysis engines that share one compartment model, knowledge base and
evidence rules:

- **Campaign agent.** A VS Code Copilot agent that runs a deep, single-agent
  source campaign across one or many targets.
- **Multi-model team runner.** A CLI that sends one frozen, hash-approved source
  packet to several models from different model families in defined roles and
  workflows, keeps their submissions independent and has other families refute them.

It covers 21 targets: OpenShell, Firecracker, Cloud Hypervisor, libkrun,
microsandbox, Hyperlight and its Wasm/JS/sandbox layers, Wasmtime, gVisor,
LiteBox, Kata Containers, nsjail, bubblewrap, sandbox-runtime, ToolHive,
agent-sandbox, OpenSandbox, E2B and e2b-runtime. Any other GitHub repository can
be added with `scan owner/repo`.

This is an independent research tool. It is not a product of, and is not endorsed
by, any vendor of the tools it evaluates.

## Architecture

```mermaid
flowchart TD
  T[Target selector] --> M[Managed checkout and baseline<br/>bin/&lt;id&gt;, revision, manifest hashes]
  M --> C[Compartment model<br/>category, archetype, TEE form and reach]
  C --> R[Skill routing<br/>domain, lesson and method skills]
  KB[Vulnerability KB<br/>layer, interface, violated assumption] --> H[Variant hypotheses]
  R --> A[Campaign agent<br/>deep single-agent review]
  H --> A
  M --> P[Frozen source packet<br/>plan.json + SHA-256]
  P -->|human approves hash| W[Team workflow]
  W --> X1[code-analysis]
  W --> X2[logic-analysis]
  W --> X3[fuzzing planner]
  X1 & X2 & X3 --> U[Candidate union<br/>no voting]
  U --> F[Refuters from other model families]
  A --> E[Evidence model<br/>status, verdict, execution type]
  F --> E
  E --> O[reports/]
```

| Layer | What it does |
|---|---|
| Compartment model | Classifies each target and finding by category (`process`, `vm`, `tee`, `language`, `intra`), archetype (Contain, Shield, Intra) and, for TEEs, form (enclave, secure world, confidential VM, coprocessor) and reach. AI agent and browser are deployment domains layered on a category. Findings are scored with CBSS v0.2 and mapped to CVSS v4 and SSVC. |
| Skill routing | [`index.json`](.github/skills/_packs/sandbox-expert-skills/index.json) maps the category to one domain skill, then adds lesson skills the stack needs (out-of-sandbox mediators, lifecycle and pools, control-plane tenancy, multi-backend policy) and the method skill for the current step. |
| Knowledge base | Tags public CVEs, incidents and papers by layer, interface, boundary and violated assumption. A known bug on a shared interface becomes a variant hypothesis for every target that exposes it. |
| Campaign agent | Records a baseline, seeds hypotheses from the KB, plans cases from per-target profiles, checks each lead against current source and models both directions of each boundary, lifecycle, concurrency and cross-component assumptions, including hypotheses the KB did not seed. It reopens targets for cross-product variants and writes reports. |
| Team runner | Splits review across models and roles under a fixed workflow. Every candidate must cite a supplied file and line and name the violated assumption. Refuters give opinions only. See [Multi-Model Reviews](#multi-model-reviews). |
| Evidence model | Keeps status (planned, source-supported, reproduced, blocked) separate from verdict, and records whether evidence is source-only, an explicit model, a local demonstration or target runtime. Model output is always unverified. |

Both engines default to source review. Builds, tests, fuzzing and any runtime
attack need your explicit approval of a disposable lab.

See [docs/architecture.md](docs/architecture.md) for the campaign design and
[docs/multi-model-orchestration-design.md](docs/multi-model-orchestration-design.md)
for the multi-model design.

## Quick Start

Windows, macOS and Linux setup, CI coverage and target-lab limits are documented
in [Platform Support](docs/platform-support.md).

For local, text-only multi-model reviews, use **Python 3.12+ and Git**. The
Python runner has no third-party dependencies and does not invoke Node.js.
It connects to an OpenAI-compatible local model server such as Ollama or vLLM;
model serving is a separate process, not an embedded inference engine.

Start your model server, set the model IDs in
[templates/teams.local.json](templates/teams.local.json), then run from this root:

```sh
python -m compartment_redteam team validate templates/teams.local.json local-source
python -m compartment_redteam team plan templates/teams.local.json local-source --checkout .
python -m compartment_redteam team run <run-id> --approve <plan-hash>
python -m compartment_redteam team results <run-id>
```

The example selects only this repository's README as a smoke test. For a real
review, change `files` and `focus` in your config and point `--checkout` to the
target's existing local Git checkout. Planning never clones, refreshes or executes
target code. Inspect the frozen plan before approving it. Audio and images are
not supported. See [the Python quickstart](docs/python-quickstart.md).

### Repository Management and Campaign Agent

The existing repository-management CLI and its tests remain JavaScript and require
Node.js 22+. They are not dependencies of the Python team runner. To check the
repository and see the registered targets:

```console
$ node compartment-redteam.mjs validate
Checked 194 internal links, 53 skills, 21 catalog targets; skipped 334 optional sibling links.

$ node compartment-redteam.mjs list
[
  { "id": "openshell", "name": "OpenShell", "repository": "https://github.com/NVIDIA/OpenShell" },
  { "id": "firecracker", "name": "firecracker", "repository": "https://github.com/firecracker-microvm/firecracker" },
  ...
]
```

Then open this folder in VS Code, select **Compartment Red Team Campaign** in Copilot
Chat and ask, for example:

```text
Scan OpenShell
```

```text
Deep source review of gvisor and kata-containers, focusing on backend downgrade and file proxies.
```

```text
Review nsjail and bubblewrap for inherited file descriptors and mount-construction races. Source mode only.
```

```text
Plan a lab evaluation of the vmm class on a disposable Linux KVM host. Propose cases,
commands, budgets and cleanup. Do not execute until I approve.
```

```text
kb mode: run the daily knowledge-base loop and list variant hypotheses for the catalog targets.
```

## Multi-Model Reviews

Single models miss bugs in correlated ways. The team runner treats a reviewer as
a **member**: one model in one role. A **group** assigns models to roles, a
**workflow** fixes how members exchange information, and a **job** binds a target,
group, workflow, source excerpts and focus. Each model carries a **family**
(its lineage), so the runner can enforce that reviewers are independent of the
producers they check.

| Role | Responsibility |
|---|---|
| `code-analysis` | Trace untrusted inputs, validation, callers and failure paths to the deciding check. |
| `logic-analysis` | Model identities, ownership, state transitions, lifecycle, concurrency and cross-component assumptions. |
| `fuzzing` | Find harness and oracle gaps and propose bounded fuzz or property tests. Never executes anything. |
| `refutation` | Seek counterevidence for pooled candidates: a deciding check, binding point or unreachable path. |

| Workflow | Flow |
|---|---|
| `independent-review-v1` | All producers review the same packet in isolation. Candidates are unioned with no voting. |
| `hunt-refute-v1` | Producers hunt in isolation. Refuters from families that produced no candidates then review the pooled candidates without seeing who produced them. |
| `cell-portfolio-v1` | Two to four groups hunt as separate cells that never see each other. Candidates are unioned. |

Rules the runner enforces:

- Only the listed excerpts are sent: at most 40 selections and 200,000 bytes,
  with hidden, key, binary and symlinked files rejected. No repository-wide upload.
- At most 12 model calls per job, one request each, no tools and no retries.
- The plan freezes revision, source text and hashes, prompts, models and
  endpoints. `team run` refuses any plan whose SHA-256 you did not approve.
- A candidate that cites an unsupplied file or line fails validation. Refuter
  stances (`supported`, `weakened`, `refuted`, `needs-evidence`) never confirm
  or remove a candidate.
- `team compare` reports per-run calls, failures, families, distinct and unique
  cited locations, challenged candidates and tokens. It flags runs whose
  revision, excerpts, focus or limits differ as not comparable.

The [default roster](docs/default-models.md) is ten open-weight models across
nine families, served through the Hugging Face router or loopback servers you
run. No model download, conversion or GPU is required to use hosted providers.
[templates/teams.example.json](templates/teams.example.json) defines it. See
[docs/multi-model-quickstart.md](docs/multi-model-quickstart.md) for setup and
[docs/Agent_Team_Composition_Research.md](docs/Agent_Team_Composition_Research.md)
for the research behind team composition. The broader design (trusted evidence
gate, review court, experiments with budget-matched arms) is a roadmap, not
implemented. Model output stays an unverified, partial-coverage lead.

Validating the example job is offline:

```console
$ python -m compartment_redteam team validate templates/teams.example.json openshell-source
{
  "jobId": "openshell-source",
  "target": "OpenShell",
  "workflow": "independent-review-v1",
  "members": [
    { "id": "code-analysis-1", "alias": "deepseek-flash", "family": "deepseek", ... },
    { "id": "code-analysis-2", "alias": "qwen-coder", "family": "qwen", ... },
    { "id": "logic-analysis-1", "alias": "glm-flash", "family": "glm", ... },
    { "id": "fuzzing-1", "alias": "gpt-oss-120b", "family": "gpt-oss", ... }
  ],
  ...
}
```

Copy the template to `.sandbox/teams.json`, set each endpoint and its API-key
environment variable, then plan, inspect and approve:

```sh
python -m compartment_redteam team plan .sandbox/teams.json openshell-source --checkout bin/openshell
python -m compartment_redteam team run <run-id> --approve <plan-hash>
python -m compartment_redteam team results <run-id>
```

Python plans and approval hashes are separate from existing JavaScript plans.
The JavaScript CLI remains available for earlier runs and repository management.

## Run a Campaign

For managed, on-demand checkouts, open this repository folder, select
**Compartment Red Team Campaign**, and say `Scan OpenShell` or `Scan owner/repo`.
The agent clones or refreshes the selected target's latest default branch in
`bin/<target-id>/` and continues a source investigation. Requests such as
`Investigate OpenShell` use the same preparation workflow as `Scan OpenShell`.
New targets do not need a hand-written catalog entry or profile first.

```sh
node compartment-redteam.mjs init
node compartment-redteam.mjs add containers/crun
node compartment-redteam.mjs scan OpenShell
node compartment-redteam.mjs scan https://github.com/containers/crun
node compartment-redteam.mjs clean OpenShell        # preview
node compartment-redteam.mjs clean OpenShell --yes  # delete disposable clone
```

The `scan` command prepares the investigation and prints the agent continuation
request; it does not itself run an LLM. Managed source and binaries live in git-ignored
`bin/`; local registration lives in `.sandbox/`. Cleanup preserves reports,
registrations and sibling repositories but deletes local edits inside managed
clones. See [docs/managed-targets.md](docs/managed-targets.md) for the full workflow.

The CLI launcher lives at the repository root so all of `bin/` can remain ignored.
New scans refuse dirty managed clones rather than overwriting local edits.
Existing `runs/` and `checkouts/` are retained as legacy local artifacts.

The original multi-root workflow remains available for existing sibling checkouts:

1. In VS Code choose **File > Open Workspace from File...** and open
   [compartment-redteam.code-workspace](compartment-redteam.code-workspace). It
   adds this repository and every target checkout as workspace roots so the
   agent and skills under `.github` are discovered.
2. In Copilot Chat select **Compartment Red Team Campaign**.
3. Send a request, for example:

   ```text
   Run a source-mode triage campaign over all targets. Do not build, install or run tests.
   ```

Results go to `reports/<UTC-timestamp>/` (git-ignored, not access-controlled):
- A `ledger.json` file.
- A report and `cases.json` for each target.
- A cross-target `summary.md`.

## Repository Layout

| Path | Purpose |
|---|---|
| [.github/agents/compartment-redteam.agent.md](.github/agents/compartment-redteam.agent.md) | The campaign agent: mission, skill routing, KB tools, guardrails, workflow, output contract |
| [.github/skills](.github/skills) | 53 skills (see below); pack indexes and gate tools in `_packs/` |
| [.github/skills/sandbox-vuln-kb](.github/skills/sandbox-vuln-kb) | Public sandbox vulnerability knowledge base: 142 products, 62 vulnerabilities and incidents, 159 papers and tools, taxonomy, compartment model and CBSS scorer, query, feed and MCP scripts |
| [.github/prompts/sandbox-skills.prompt.md](.github/prompts/sandbox-skills.prompt.md) | Maintenance procedure for skills, KB and gates |
| [.github/workflows](.github/workflows) | `skills-gates` (every push and PR), daily KB feed, weekly compartment refresh |
| [.githooks/pre-commit](.githooks/pre-commit) | Blocks commits containing private-overlay material |
| [targets/catalog.md](targets/catalog.md) | Target list, isolation class, class skill, profile, KB product id, embedding relationships, candidate targets |
| [targets](targets) | One profile per target, plus OpenShell's 136-entry scope register |
| [research/architecture-comparison.md](research/architecture-comparison.md) | Cross-target comparison of isolation models, interfaces, boundaries, dependencies and recurring risks |
| [docs](docs) | Architecture, managed targets, multi-model design and quick start, default models, team-composition research |
| [templates](templates) | Report, case and team-configuration templates |
| [compartment-redteam.mjs](compartment-redteam.mjs) | Helper CLI: `init`, `add`, `list`, `scan`, `clean`, `validate`, `validate-cases`, `baseline`, `inventory`, `team` |
| [src](src), [test](test) | CLI library code and unit tests |

### Skills

| Group | Skills |
|---|---|
| Campaign | `sandbox-campaign` |
| Knowledge base | `sandbox-vuln-kb` |
| Method | `sandbox-threat-model`, `sandbox-target-research`, `sandbox-source-audit`, `sandbox-system-analysis`, `sandbox-runtime-evaluation`, `sandbox-evidence-reporting`, `sandbox-tool-selection` |
| Isolation class | `sandbox-vmm-assurance`, `sandbox-userspace-kernel-assurance`, `sandbox-language-runtime-assurance`, `sandbox-process-isolation`, `sandbox-orchestration-assurance` |
| Specialist | `sandbox-agent-attacks`, `sandbox-transitive-authority`, `sandbox-fleet-governance`, `sandbox-protocol-assurance`, `sandbox-platform-assurance`, `sandbox-incident-reconciliation` |
| Compartment domains | `process-container-sandbox-security`, `vm-hypervisor-security`, `tee-security`, `language-runtime-sandbox-security`, `intra-process-compartment-security`, `browser-sandbox-security`, `ai-agent-sandbox-security`, `hardware-side-channel-fault`, `firmware-boot-attestation-chain` |
| Hunt methods | `trust-boundary-interface-audit`, `boundary-fuzzing`, `formal-modelling-for-boundaries`, `variant-analysis`, `severity-triage-cbss`, `disclosure-patch-review`, `research-labs-emulation`, `literature-monitoring`, `taxonomy-labelling-method`, `internal-to-public-generalization` |
| Platform lessons | `substrate-mapping-and-blast-radius`, `out-of-sandbox-mediators`, `sandbox-lifecycle-and-pool-security`, `control-plane-tenancy-isolation`, `multi-backend-sandbox-policy`, `untrusted-code-hosting-design-review` |
| Multi-model orchestration | `sandbox-model-orchestration`, `redteam-team-design`, `redteam-team-optimiser`, `redteam-evidence-gate`, `redteam-adversarial-review`, `redteam-tournament`, `redteam-eval`, `orchestration-research` |

The agent routes to these deterministically from
[`_packs/sandbox-expert-skills/index.json`](.github/skills/_packs/sandbox-expert-skills/index.json):
classify the target with the compartment model, then load one domain skill, the
lesson skills the stack needs and the method skill for the current step.

## Helper CLI

Requires Node.js 22 or later; no dependencies.

```sh
npm test                                         # unit tests
node compartment-redteam.mjs validate            # links, agent/skill frontmatter, catalog and workspace coverage
node compartment-redteam.mjs validate-cases reports/<campaign>/<target>/cases.json
node compartment-redteam.mjs baseline gvisor vmm # HEAD, shallow state, dirty paths, manifest hashes (JSON)
node compartment-redteam.mjs inventory ../nsjail # manifest hashes for one directory
```

`baseline` accepts target names, isolation classes from the catalog, or `all`.
It uses bounded Git metadata commands with `core.fsmonitor=false`, optional locks
disabled and submodule status traversal disabled. Submodule worktrees need separate
coverage. Manifest hashes and dirty filenames are not a complete source snapshot.
`validate` checks repository structure, not campaigns. `validate-cases` rejects
inconsistent evidence, omitted declared obligations and false completion states;
it cannot assess the truth or quality of the submitted analysis. Schema-v2 artifacts
must be migrated with explicit families and analysis obligations, not just renumbered.

## Knowledge Base

The [sandbox-vuln-kb](.github/skills/sandbox-vuln-kb/SKILL.md) skill tags every
public bug by layer, interface, boundary and violated assumption (shape, order,
timing, provenance, identity, completeness, uniqueness). A bug in one sandbox
becomes a variant hypothesis for every target that exposes the same interface.
It needs Python 3.10+ and PyYAML.

```sh
cd .github/skills/sandbox-vuln-kb
python tests/run_tests.py                        # offline self-test
python scripts/build_index.py                    # build/kb.sqlite (git-ignored)
python scripts/kbq.py surface gvisor             # attack surface of a catalog target
python scripts/kbq.py variants --interface virtio-fs --assumption timing
python scripts/kbq.py show CVE-2025-0033         # one record with its links
python compartment/scripts/ckb.py search "symlink mount race runtime" --type record --k 3
python compartment/scripts/ckb.py score --arc C --cls A1 --ch G --ol C --f 3 --dir DEP   # CBSS v0.2 tier
python scripts/run_daily.py                      # public feeds -> build/DAILY_BRIEF.md (network)
```

The same queries are available to the agent as read-only MCP tools (`kb_*`,
`compartment_*`) through [.vscode/mcp.json](.vscode/mcp.json), which starts
`scripts/mcp_server.py` with `python` from `PATH`.

Provision Python/PyYAML separately with approval. Source/plan campaigns must not
install packages or use `uv --with`; if unavailable, read public records manually
and record KB query coverage as blocked while continuing independent analysis.

The focused adapter/pipeline security tests need only Python's standard library.
Run from the repository root; this does not replace the full KB tests:

```sh
python -B -m unittest discover -s .github/skills/sandbox-vuln-kb/tests -p "test_*security.py"
```

**Data handling.** This repository has a public remote. The KB here holds
public facts only. Keep internal platform details, internal links, target
priorities, hunts and findings in a private overlay outside this repository and
set `SVKB_PRIVATE_DIR` to it; build with `--include-internal` only locally.
Enable the leak gate once per clone:

```sh
git config core.hooksPath .githooks   # needs SVKB_PRIVATE_DIR; SVKB_PYTHON overrides `python`
```

## Safety Limits

- The agent cannot be invoked by other agents and does not delegate.
- Source mode never runs target code, builds, tests or package managers. Reviewed
  framework helpers and the documented offline KB scripts are explicit exceptions
  for metadata, indexing and artifact checks; indexing writes generated files.
- Runtime work needs approval of the environment, endpoints, actions, limits,
  duration and cleanup. It must use synthetic secrets and local fixtures only.
- No disclosure, product patches, CI hooks, scheduled jobs or auto-approval changes.

These are instructions to the agent, not a technical sandbox around it. Keep
VS Code tool confirmations on.

## Status and Limits

- Profiles were written against the revisions listed in the catalog. All
  checkouts except OpenShell are shallow clones without submodules.
- Profiles contain verified file paths and unverified hypotheses. No security
  evaluation has been run by creating this repository.
- Scheduling, reasoning and ledger updates are performed by the VS Code agent,
  not a standalone execution engine. No end-to-end campaign has yet established
  discovery quality. Passing helper tests is not proof of deep-research effectiveness.
- KB seed tags were mostly inferred automatically (`tags_source: auto`); confirm
  them before relying on a variant match. The KB feed ingesters have only been
  exercised offline against fixtures.
- Source review on Windows cannot validate Linux kernel, KVM, CNI, Seatbelt,
  WFP or hardware behavior.
