---
name: sandbox-target-research
description: "Use for sandbox-specific security research, onboarding local targets, comparative red teaming, advisory and patch applicability, and selecting microVM, userspace-kernel, Wasm, process, orchestration or MCP boundary tests."
user-invocable: false
---

# Target Research and Boundary-Specific Evaluation

## Inputs and Scope

Load the [target catalog](../../../targets/catalog.md), the selected checkout and
any existing target profile. Defaults and runtime authorization are defined by the
campaign agent. This skill does not authorize tests, dependency downloads, fetching
history, deployment or contact with services mentioned in research documents.

## Procedure

1. Resolve each selected repository's canonical path, origin, HEAD, dirty state,
   shallow status and available submodules/LFS content using read-only inspection.
   Read applicable instructions and disclosure policy. Record missing evidence;
   do not substitute a sibling dependency's HEAD for the product's pinned version.
2. Classify the actual boundary: SDK/API, policy mediator, orchestrator, shared-kernel
   process/container, userspace kernel, VMM, library OS or language/Wasm runtime.
   Follow startup configuration to the selected backend and enforcement owner.
   Separate deployment guarantees from library contracts and caller obligations.
3. Build a source map from untrusted entry through parsing, admission, identity,
   policy decision, privileged operation and cleanup. Record deciding symbols,
   callers, error paths, tests, optional features and unsupported platforms.
   Diagram trusted host functions, brokers, shared services and cross-tenant state.
4. Research upstream security advisories, release notes, patch commits and relevant
   papers using primary sources where possible. Record URL, retrieval date,
   affected/fixed versions, prerequisites, feature flags, reachable code and local
   revision evidence. Check backports and dependency pins; version strings or CVE
   matches alone do not prove vulnerability. A patch is a hypothesis and regression
   lead, not proof of exploitability. Mark unavailable history as a blocker.
5. Create target-qualified claim IDs such as `gvisor-FS-001`. Extract claims from
   current docs/source and distinguish historical claims, contradictions, current
   evidence and assumptions. Reuse OpenShell's register only for OpenShell.
6. Apply the boundary matrix below. For each applicable family state an invariant,
   attacker tier, prerequisites, smallest falsifying observation, positive/negative
   controls, independent observer, limits and cleanup. Mark omitted families with
   reasons. Route to existing specialist skills rather than inventing new scanners.
7. Prefer existing unit, integration, conformance and regression tests. Where useful,
   plan bounded property tests, parser/state-machine fuzzing, lifecycle concurrency
   tests, and differential tests against documented semantics or a patched baseline.
   Define corpus, seed, coverage goal, oracle, stop budget and minimal reproducer.
   Differential disagreement is a lead, not automatically a vulnerability. Tests,
   fuzzers and PoCs execute code and require the agent's explicit lab gate.
8. For comparisons, hold workload, attacker authority and observation criteria
   constant, but retain each backend's configuration and limitations. Separate
   unsupported features from broken promises. Never transfer pass/fail results
   across products, operating systems, dependency versions or isolation classes.

## Boundary Matrix

| Family | Required questions | Existing skill routes |
|---|---|---|
| Admission and authority | Is identity bound to the resource/action? Can missing controls, invalid policy or backend fallback launch a weaker sandbox? | threat-model, source-audit, fleet-governance |
| Filesystem and process | Mounts, symlinks/TOCTOU, path traversal, inherited FDs, capabilities, namespace setup, IPC, seccomp and process-tree containment | source-audit, runtime-evaluation, platform-assurance |
| Network and mediation | Raw sockets, IPv4/IPv6, DNS, local sockets, redirects, proxy bypass, TLS/authority mismatch and parser disagreement | protocol-assurance, transitive-authority |
| VM and userspace kernel | Guest-controlled device/syscall/RPC input, shared-memory bounds, VMM/Sentry confinement, host services and snapshot state | source-audit, platform-assurance, runtime-evaluation |
| Wasm, JS and host calls | Memory/table bounds, unsafe bindings, serialization, import/WASI capabilities, host-call reentrancy, traps, fuel and state reset | source-audit, platform-assurance, runtime-evaluation |
| Secrets and dependent services | Token scope/lifetime, injection and response leaks, shared caches, confused deputies, remote workers and cross-agent channels | transitive-authority, protocol-assurance |
| Orchestration and lifecycle | RBAC, attach/exec identity, warm pools, reuse, revocation races, nested delegation, cleanup and persistence | fleet-governance, runtime-evaluation |
| Availability | Bounded CPU, memory, PID, disk, I/O and concurrency controls; cancellation including host calls and delegated work | fleet-governance, platform-assurance |
| Agent and MCP behavior | Untrusted prompts/tool descriptions, command arguments, poisoned results and actual unauthorized boundary effects | agent-attacks, transitive-authority |
| Supply chain and assurance | Embedded versions, images, build flags, attestations, optional GPU/TEE paths, logs and deployed-versus-reviewed artifacts | platform-assurance, evidence-reporting |

Route names refer to the sibling `sandbox-<route>/SKILL.md` skills. Load the
applicable skill before planning that family; a matrix row is not a complete test.

## Deliverable

Within the authorized run directory, write a target profile (or a report section
for a small review) containing baseline, boundary class, architecture/source map,
advisory applicability, attacker model, dependency ownership, backend matrix,
invariants and evidence gaps. Populate the existing report and case templates with
the actual target and target-qualified claim IDs. Record which research and skills
were loaded. Keep source-supported hypotheses separate from reproduced effects.

On Windows, source inspection does not validate Linux namespaces, KVM, CNI or
hardware enforcement. Runtime blockers must remain visible in the final coverage.