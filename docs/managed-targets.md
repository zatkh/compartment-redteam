# Managed Sandbox Targets

Requires Node.js 22+ and Git on PATH. Open this framework folder in VS Code;
pre-cloning all 21 maintained targets is no longer necessary.

## Commands

Run from the framework root:

```sh
node compartment-redteam.mjs init
node compartment-redteam.mjs list
node compartment-redteam.mjs add OpenShell
node compartment-redteam.mjs add microsoft/openvmm
node compartment-redteam.mjs add https://github.com/google/nsjail
node compartment-redteam.mjs scan OpenShell
node compartment-redteam.mjs scan microsoft/openvmm
```

Equivalent npm scripts are `npm run init`, `npm run add -- <selector>`,
`npm run scan -- <selector>` and `npm run clean -- <selector>`.

| Command | Behavior |
|---|---|
| `init` | Creates local state, checkout and run directories. No download. |
| `add <selector>` | Registers a target locally. No clone, build or investigation. |
| `list` | Lists maintained and locally registered names, IDs and URLs. |
| `init <selector>` | Registers and shallow-clones a target, or reuses its owned clone. |
| `scan <selector>` | Clones or refreshes the latest upstream default branch in `bin/<id>/`, then prepares baseline, ledger, cases, report, brief and workspace in `reports/<run-id>/`. |
| `baseline <name-or-id>` | Reads an existing managed checkout, falling back to a maintained sibling checkout. Does not clone. |
| `clean [selector-or-all]` | Previews deletion of managed clones; defaults to all owned clones. |
| `clean [selector-or-all] --yes` | Deletes the listed managed clones, including all their source, binaries, caches and local edits. |

Known names such as `OpenShell` resolve from
[repositories.json](../targets/repositories.json). New targets accept a GitHub
HTTPS repository URL or `owner/repo`. Afterwards the generated `owner-repo` ID
or an unambiguous repository basename also works for add/init/scan/clean.
Unknown bare names fail with guidance; ambiguous names require an owner or ID.
Credentials in URLs, SSH/local transports, branch URLs, query strings and fragments
are rejected. There is no automatic GitHub search or guessing.

## Start Investigating

In Copilot Chat choose **Compartment Red Team Campaign** and say:

```text
Investigate OpenShell using its latest source, then write the source investigation report.
```

Or provide any explicit GitHub repository:

```text
Scan https://github.com/microsoft/openvmm for trust-boundary and lifecycle flaws.
```

The agent runs the helper and then continues source analysis in the prepared run.
For a new target it derives a provisional profile, selects the appropriate skills
and investigates interfaces and system invariants without requiring catalog edits.
It must not stop at registration or baseline collection.

The CLI alone does not invoke an LLM. It prints a run directory, investigation
brief, generated `scan.code-workspace` and a continuation request. Open that
workspace and give the printed request to the campaign agent to continue the same
run. Prepared case templates deliberately fail validation until investigated.

## Storage and Cleanup

```text
.sandbox/targets.json       Local registrations (retained by clean)
.sandbox/managed/<id>.json  Ownership receipts for managed clones
bin/<id>/             Disposable cloned source and any binaries/caches
reports/<run-id>/              Baselines, reports, cases and per-run workspace
```

All three top-level directories are git-ignored. The CLI launcher is
`compartment-redteam.mjs` at the repository root, outside ignored `bin/`.
Legacy `checkouts/` and `runs/` remain ignored and are not deleted or migrated
automatically. This prevents accidental normal
Git additions, not deliberate `git add -f`, disclosure or filesystem access.
New registrations are local; promote reviewed public mappings to the maintained
registry separately when they should be shared with other users.

```sh
node compartment-redteam.mjs clean OpenShell
node compartment-redteam.mjs clean OpenShell --yes
node compartment-redteam.mjs clean all --yes
```

Cleanup deletes whole disposable clones rather than guessing which files are
binaries. It removes compiled artifacts even when the target's own ignore rules
miss them. It requires ownership receipts, refuses checkout-root symlinks/junctions
and never visits sibling repositories. Nested directory links are removed without
deleting their external targets. Reports, registrations and unknown/unowned
directories are preserved. Do not run cleanup concurrently with external writers;
this is not an OS-level containment mechanism. Back up wanted local edits first.

Subsequent `scan` re-clones a cleaned target. For a clean existing clone, it fetches
the registered repository's current default-branch HEAD and checks out that revision
detached, with hooks disabled. It refuses dirty clones instead of overwriting local
edits. Fetch failures stop preparation instead of silently reviewing stale source.
`init` still reuses an existing clone without refreshing. Resume an existing run
without `scan` to preserve its recorded baseline. Legacy clones under `checkouts/`
are left untouched; new managed clones are acquired under `bin/`.
A failed clone retains an ownership receipt for explicit cleanup and retry. A
crash may leave a lock; inspect the operation and lock before removing it manually.

## Acquisition Limits

Cloning uses HTTPS, a shallow default-branch checkout, no recursive submodules,
no Git templates/hooks and isolated Git system/global configuration. Credential
helpers and terminal prompts are disabled. This initial workflow supports public
GitHub source acquisition; private/authenticated or enterprise-hosted repositories
need a separately reviewed acquisition path. It may also need separately configured
trust/proxy handling on corporate networks because global Git configuration is ignored.

There are no release-asset downloads, LFS smudge downloads, builds, package installs
or target execution. Upstream-tracked binary blobs may still be checked out; they
remain inside the ignored disposable directory. Git checkout/transport is not an
OS sandbox. Submodules, LFS content and full history remain coverage gaps unless
separately acquired with authorization. Runtime research still needs lab approval.

The framework's `validate` command skips managed checkouts and optional sibling
links, so a fresh install can validate before any target is downloaded. It still
checks internal documentation, skill metadata and maintained target mappings.