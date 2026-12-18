---
name: multi-backend-sandbox-policy
user-invocable: false
description: >
  Hunt gaps in products that express ONE sandbox policy but enforce it through SEVERAL backends: per-OS
  enforcers (Seatbelt on macOS, bubblewrap or Landlock on Linux, AppContainer on Windows, containers, microVMs),
  runtime handlers chosen per workload (gVisor or microVM, RuntimeClass), and best-effort enforcers that drop
  rules the platform cannot express. Finds semantic differences between backends, silent downgrades when a
  backend is missing, configuration precedence that untrusted code can influence, and policy derived from
  untrusted input. Use it for coding-agent and local-agent sandboxes, sandbox SDKs and platforms with
  selectable isolation. Do NOT use it to break one backend in depth (process-container-sandbox-security,
  vm-hypervisor-security) or for prompt-injection chains (ai-agent-sandbox-security).
---

# Multi-backend sandbox policy

Authorised research only, on your own machines and test accounts.

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `multi-backend-sandbox-policy.internal.md` from it.

## 1. Scope and mental model

A policy such as "write only inside the workspace, network only to these domains" is a specification; each
backend is an implementation with its own semantics. Public examples of one policy over several enforcers:

| Product | Backends | Source |
|---|---|---|
| sandbox-runtime | `sandbox-exec` on macOS, bubblewrap on Linux, proxy-based network filtering | [1] |
| Claude Code sandboxing | bubblewrap on Linux, Seatbelt on macOS, proxy outside the sandbox | [2] |
| Gemini CLI | Seatbelt with six built-in profiles (default `permissive-open`: write limits, network allowed), or Docker/Podman; selected by flag, environment variable or settings file in that order of precedence | [3] |
| Cloud Run | gVisor-based first generation or microVM second generation; either may be selected if unspecified | [4] |
| GKE Sandbox | gVisor and microVMs | [5] |
| Kubernetes | `RuntimeClass` maps a pod to a runtime handler | [6] |
| Landlock | detects the kernel ABI and, in its documented best-effort pattern, drops rights the kernel does not support | [7] |

Three things follow. **Semantics differ**: path resolution, symlinks, case sensitivity, Unix sockets, localhost,
IPv6 and child processes behave differently per backend. **Strength differs**: some backends share the host
kernel and some do not, so the same escape is a different category and severity per backend. **Selection is
logic**: whichever code picks the backend, merges config sources and handles "backend unavailable" is part of
the trusted computing base. bubblewrap shows how selection changes over time: it once had a setuid mode for
systems without unprivileged user namespaces and removed it [8].

| Model field | Value |
|---|---|
| Category | per backend actually used (`process` for same-kernel enforcers, `vm` for microVMs, `language` for runtimes) |
| Archetype | `C` Contain |
| Direction | `OUT` |
| Dominant classes | `P1` incomplete mediation (a rule not expressible in one backend), `P4` mechanism misconfiguration (weak default profile, silent downgrade), `P2` policy-state tampering (sandboxed code influences the next run's config), `G2` reference provenance (paths and roots), `P3` composition mismatch (front end assumes the backend enforces what it cannot) |

## 2. Attack surface map

| Surface | Untrusted input | Classes | Public example |
|---|---|---|---|
| Policy-to-backend translation | the policy itself, workspace layout | `P1`, `P3` | Landlock best-effort drops unsupported rights [7] |
| Backend selection and fallback | host state (kernel version, missing Docker, disabled namespaces) | `P4` | Cloud Run environment selection [4]; bubblewrap removed setuid mode [8] |
| Configuration precedence | environment, settings files, flags | `P2` | Gemini CLI precedence flag > environment > settings [3]; check whether code in the sandbox can write any of them |
| Roots and paths derived at run time | model- or user-supplied paths | `G2`, `P2` | Codex CLI treated a model-generated working directory as the writable root, bypassing the workspace boundary (GHSA-w5fx-fh39-j5rw) [9] |
| Network rules | DNS, IP literals, Unix sockets, localhost | `P1` | proxy filter vs kernel filter semantics differ (out-of-sandbox-mediators) |
| Profiles and presets | profile names, environment variables | `P4` | Gemini CLI Seatbelt profiles set via an environment variable [3] |
| Windows backends | capabilities, brokers | `A2`, `P1` | AppContainer capabilities and brokered access [10] (process-container-sandbox-security) |

## 3. Hunt checklist

1. **Write the policy down** as primitives: read paths, write roots, deny paths, process spawn, network
   allow-list, localhost, Unix and named sockets, devices, environment, IPC.
2. **Translation table.** One column per backend; for each primitive record how it is enforced and mark cells
   that are "not expressible", "approximated" or "enforced elsewhere" (for example by a proxy). Each such cell
   is a lead.
3. **Differential probe suite.** One authorised probe per primitive (write outside root, follow a symlink out,
   connect to localhost, connect to a Unix socket, resolve and connect to a non-listed domain, spawn a
   helper that outlives the parent). Run the same suite on every backend and OS version. Oracle: the policy, not
   any one backend. Any disagreement is a finding lead.
4. **Downgrade paths.** Remove each prerequisite in turn (old kernel ABI, user namespaces off, container engine
   absent, nested virtualisation off). Record: fail closed, fall back to a weaker backend, or run unsandboxed.
   Check what the user is told.
5. **Config precedence.** List every config source and its precedence. Can sandboxed code write a settings
   file, `.env`, shell profile or project config that changes the backend, profile or allow-list next run? (Hand
   off write-then-execute chains to ai-agent-sandbox-security.)
6. **Run-time roots.** Find every place the writable root, working directory or mount list is computed. Inputs
   from the model, the repository or the environment must be canonicalised against where the user started [9].
7. **Version gates.** List OS builds, feature flags and experimental backends. Confirm the strongest
   available backend is actually selected and that experimental ones are labelled.
8. **Equivalence claims.** Where docs present backends as equivalent, show where they are not (shared kernel
   vs VM) and score per backend.

## 4. Tools and harnesses

| Tool | Use | Source |
|---|---|---|
| sandbox-runtime | open reference for macOS and Linux enforcement plus proxy | [1] |
| bubblewrap | Linux backend to reproduce translation issues | [8] |
| Landlock ABI checks | test behaviour on kernels with older ABIs | [7] |
| Probe suite | write once, run per backend, store the outcome matrix as evidence | n/a |

## 5. Severity notes (CBSS v0.2)

- Score per backend: the same bypass is `CAT:process` on a same-kernel backend and may be harmless on a VM
  backend. Record the backend in the finding.
- A silent downgrade to "unsandboxed" is `P4` with the `OL` of whatever the policy was protecting; `AP:X` if
  it needs a specific host state the attacker cannot cause, `AP:B` if the attacker can cause it.
- Config written by sandboxed code that weakens the next run is `P2`, `PS:P`.
- `F`: every user of the product on the affected OS or backend (often `F:3` or `F:4` for a popular tool).

## 6. Public case studies

1. Codex CLI GHSA-w5fx-fh39-j5rw: model-generated cwd became the writable root [9].
2. Gemini CLI: six Seatbelt profiles plus container backends, three config sources with precedence [3].
3. Cloud Run: one service, two possible isolation generations [4].
4. Landlock best-effort pattern: policy weakens on older kernels by design [7].
5. bubblewrap: setuid mode removed, unprivileged user namespaces required [8].

## 7. Hand-offs

- One backend in depth: **process-container-sandbox-security**, **vm-hypervisor-security**, **language-runtime-sandbox-security**.
- Network enforcement outside the sandbox: **out-of-sandbox-mediators**.
- Agent chains that write config: **ai-agent-sandbox-security**.
- Turning a disagreement into a test oracle: **formal-modelling-for-boundaries** (policy as spec).
- Scoring: **severity-triage-cbss**.

## 8. Sources

1. sandbox-runtime: https://github.com/anthropic-experimental/sandbox-runtime
2. Anthropic, Claude Code sandboxing: https://www.anthropic.com/engineering/claude-code-sandboxing
3. Gemini CLI sandbox docs: https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/sandbox.md
4. Cloud Run execution environments: https://cloud.google.com/run/docs/about-execution-environments
5. GKE Sandbox: https://cloud.google.com/kubernetes-engine/docs/concepts/sandbox-pods
6. Kubernetes RuntimeClass (docs source): https://github.com/kubernetes/website/blob/main/content/en/docs/concepts/containers/runtime-class.md
7. Linux Landlock: https://docs.kernel.org/userspace-api/landlock.html
8. bubblewrap README: https://raw.githubusercontent.com/containers/bubblewrap/main/README.md
9. Codex GHSA-w5fx-fh39-j5rw: https://github.com/openai/codex/security/advisories/GHSA-w5fx-fh39-j5rw
10. AppContainer isolation: https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation
