---
name: ai-agent-sandbox-security
user-invocable: false
description: >
  Hunt trust-boundary bugs in AI-agent deployments: agent tool sandboxes, code-interpreter sandboxes,
  coding agents on developer machines and in hosted VMs, MCP clients and servers, egress and credential
  proxies, and the control planes that pool sandboxes. AI agent is a deployment DOMAIN (domain=ai-agent),
  not an isolation mechanism: every finding keeps the category of the mechanism it defeats (process by
  default, vm for microVM sandboxes, language for interpreter sandboxes). Covers prompt-injection-to-escape
  chains, tool poisoning, write-then-execute config trust, writable-root and allow-list errors, egress and
  exfiltration paths, and credential exposure, mapped to the compartment model and OWASP LLM Top 10. Use it
  when an LLM-driven planner can trigger actions inside or across a sandbox. Do NOT use it for model
  jailbreak or content-safety testing without a boundary crossing, and hand substrate escapes to
  process-container-sandbox-security, vm-hypervisor-security or language-runtime-sandbox-security.
---

# AI-agent sandbox security

Authorised research only: use your own agents, workspaces, MCP servers and tenants; never attack other
customers or production providers; report through each vendor's disclosure programme. No weaponised
payloads here; injection test strings stay benign (canaries, not malware).

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `ai-agent-sandbox-security.internal.md` from it.

## 1. Scope and mental model

| Model field | Value | Note |
|---|---|---|
| Domain | `ai-agent` | compartment_model.yaml `domains`; v0.2 note: AI-agent sandbox is a domain, not a mechanism |
| Category | from the mechanism: `process` (default, family `process-ai-agent-sandbox`), `vm` (microVM/VM sandboxes), `language` (interpreter/Wasm sandboxes) | never invent an "ai" category |
| Archetype | `C` Contain for the sandbox; the planner is a deputy that holds the user's authority | |
| Directions | `DEP` (injected content makes the agent/host act), `OUT` (sandbox to host/network), `IN` (malicious server/content into the client host), `LAT` (tenant to tenant via control plane) | |
| Dominant classes | `A1` confused deputy (planner, MCP proxy, host executing agent-written files), `G2` provenance (paths, tool metadata, tokens), `P1` incomplete mediation (allow-lists, egress filters), `P4` misconfiguration (unrestricted egress, broad scopes), `A2` over-privileged agent, `A4` cross-tenant service, `L2`/`L4` pool residue | |

Mental model: an agent adds a probabilistic component to the trusted computing base. Treat the planner as
a deputy that holds the union of every tool's authority and reads attacker-influenced text. A finding is a
boundary crossing, not a jailbreak: show which compartment's authority was used by which untrusted
principal, through which channel. OWASP's LLM Top 10 names the relevant risk classes, notably Prompt
Injection (LLM01), Sensitive Information Disclosure (LLM02), Supply Chain (LLM03), Improper Output Handling
(LLM05) and Excessive Agency (LLM06) [1].

Chain template (one row per hop, each hop labelled with the model):
`untrusted source -> planner context (provenance) -> tool call (A1, DIR:DEP) -> sandbox/substrate action
-> crossing (OUT/IN/LAT) -> sink (exfil, host exec, credential use)`.

## 2. Attack surface map

| Interface | Untrusted side | Typical classes | Public example |
|---|---|---|---|
| Tool descriptions / MCP manifests | MCP server author | `A1`, `G2` (`provenance`) | Tool poisoning: hidden instructions in tool descriptions made Cursor read `~/.cursor/mcp.json` and SSH keys; rug pulls and cross-server shadowing [3] |
| Retrieved content (issues, pages, email, files) | content author | `A1` via LLM01 | Jules: injection in a GitHub issue led the agent to download and run a C2 implant; outbound internet was unrestricted [5] |
| MCP OAuth discovery and authorization URLs | malicious MCP server | `G1`, `I1`, `DIR:IN` | CVE-2025-6514: mcp-remote turned a crafted `authorization_endpoint` into OS command execution (fixed 0.1.16) [4]; MCP guidance: allow only http(s) schemes and never open URLs via a shell [2] |
| MCP proxy servers to third-party APIs | malicious MCP client | `A1` | MCP confused-deputy: static client ID + dynamic registration + consent cookie lets an attacker obtain codes without consent [2] |
| Tokens passed through MCP servers | any client | `G2`, `A1` | MCP: token passthrough is forbidden; servers must not accept tokens not issued for them [2] |
| OAuth metadata URLs fetched by clients | malicious server | `A1` (SSRF) | MCP: block private/link-local ranges incl. metadata endpoints; watch DNS rebinding and redirects [2] |
| State handles in tool arguments | other users | `A4`, `G5` | MCP: possession of a state handle is not authentication; bind handles to the verified user [2] |
| Local MCP servers and one-click config | config author | `A1`, `P4` | MCP: show the exact command, require consent, sandbox local servers [2] |
| Sandbox writable root and path policy | model-generated arguments | `G2`, `P4` | CVE-2025-59532: Codex CLI treated a model-generated cwd as the sandbox writable root [6] |
| Sandbox image internals (PATH, root helpers) | code run in the sandbox | `A1`, `P4` | Copilot Enterprise Python sandbox: a root loop ran `pgrep` via a PATH containing a user-writable dir, giving root in the container but no breakout [7] |
| Privileged local services | code in the agent container | `A1`, `P4` | CVE-2025-9074: Docker Engine API reachable from containers, with or without ECI [8] |
| Egress proxy / allow-lists / DNS | injected instructions | `P1`, `P4` | Jules unrestricted egress [5]; ShadowLeak, Codex cloud allow-list (KB) [unverified link; see KB] |
| Files the host later executes (`mcp.json`, `.vscode/*`, `.git/hooks`) | agent inside sandbox | `A1` via `CH:O` | Cursor and Copilot config-file trust CVEs (KB `CVE-2025-54135`, `CVE-2025-53773`, `CVE-2026-26268`) [unverified link; see KB] |
| Control plane (sandbox ids, pools, shared stores) | other tenant | `A4`, `L4` | shared Code Interpreter storage across GPTs (KB `INC-2024-chatgpt-custom-gpts-code-interpreter-shared`) [unverified link; see KB] |

## 3. Hunt checklist

1. **Inventory channels into planner context.** Tool outputs, retrieved docs, web pages, issues, file
   contents, tool descriptions, server instructions. Mark each with its author. Any non-user author is an
   injection source (LLM01 [1]). Method: seed benign canary instructions per channel and observe tool calls.
2. **Inventory authority.** For each tool: what it can do without approval, which credentials it holds,
   which hosts it can reach. The planner's authority is the union (LLM06 [1]). Class `A2`.
3. **Approval semantics.** When is the user asked, what do they see, and does approval persist? Jules
   only proposed a plan at session start and auto-approved after a timeout [5]; Cursor's confirmation hid
   full tool arguments [3]. Class `P1`.
4. **Write-then-execute audit.** List every file the unsandboxed host reads or runs after a session
   (IDE settings, MCP config, git hooks, task runners, `.env`). If the sandboxed agent can write any of
   them, the sandbox is crossed through `CH:O` (`A1`, `DIR:OUT`).
5. **Writable root and path resolution.** Confirm the writable root is fixed from the user's session, not
   from model output, and canonicalised (symlinks, case folding) [6]. Use the path rules from
   process-container-sandbox-security (`openat2` resolve flags [13]).
6. **Pre-approved commands.** For each allow-listed command, enumerate flags that execute other programs
   or read arbitrary files; test argument injection and chaining. Class `P1`.
7. **Egress.** Test allow-list matching (subdomains, redirects, IDN, ports), DNS, and non-HTTP sockets.
   Treat broad allow-lists as `P4`. MCP clients should block private and link-local ranges and validate
   redirects [2].
8. **Credentials.** Where do secrets live (env, files, proxy injection)? Can the agent read or forward
   them? Are tokens audience-bound and scope-minimised [2]? Class `A2`/`G2`.
9. **MCP client hardening.** Pin tool descriptions (hash) and alert on change (rug pull), show full
   descriptions and arguments, isolate servers from each other (shadowing) [3]; validate authorization
   URL schemes and avoid shell URL opening [2][4].
10. **MCP server/proxy.** Per-client consent before third-party authorization, exact redirect-URI
    matching, state validation, audience checks, handle binding [2].
11. **Substrate.** Probe from inside: privileged sockets (engine APIs, metadata services) [8], root-run
    helpers and PATH order [7], kernel/VMM surface. Hand escapes to the substrate skill and keep its
    category.
12. **Control plane and pools.** Two-tenant authz matrix on sandbox/session ids; recycle a sandbox and
    inspect for prior files, env, tokens, processes (`A4`, `L4`); clone-and-diff for snapshot reuse (`L2`).
13. **Write the boundary statement.** For each chain, one sentence: "<principal> made <deputy> use
    <authority> across <boundary> via <channel>". If you cannot write it, it is not a sandbox finding.

## 4. Tools and harnesses

| Tool | Link | Good for | Licence |
|---|---|---|---|
| MCP security best practices | [2] | server/client checklist: confused deputy, token passthrough, SSRF, local servers, URL validation, scopes | - |
| OWASP LLM Top 10 | [1] | risk taxonomy for reports | - |
| Invariant tool-poisoning write-up (incl. MCP-Scan mention) | [3] | test cases for poisoning, rug pull, shadowing | see vendor |
| Substrate harnesses (syzkaller, VMM fuzzers) | via sibling skills | escapes below the agent | - |
| KB benchmarks and seeds | `sandbox-vuln-kb` skill | `agentdojo-2024`, `mcp-security-bench-2025`; `kbq.py variants INC-2025-mcp-clients-github-mcp-server-tool-poisoning` | - |
| ATT&CK T1611 | [10] | mapping container escapes from agent sandboxes | - |

## 5. Severity notes (CBSS v0.2)

- Vector keeps the mechanism's `CAT` (e.g. `CBSS:0.2/CAT:process/ARC:C/CLS:A1/CH:G/OL:A/F:1/DIR:DEP/...`)
  and records `domain=ai-agent` in the finding metadata.
- `OL`: secret or private-repo exfiltration is `A`; host command execution as the user is `C`; root in
  the sandbox only (Copilot Python example [7]) is `C` over the sandbox with `CD:1` because the container
  boundary still stands.
- `F`: one user's machine or session `F:1`; a shared project/organisation `F:2`; every tenant on a pool
  `F:3`; provider fleet `F:4`.
- `AP`: if the product's job is to read untrusted content (issues, web, email), content authorship is the
  baseline adversary (`AP:B`); if the victim must open a malicious repo or add a malicious server, `AP:U`.
- `TM` per R5: many vendors exclude "prompt injection alone"; a finding that crosses a documented sandbox
  boundary (writable root, egress policy, credential isolation) is in-model even if injection is the
  entry. Record `TM:G` where the product is silent.
- `DT`: agent actions logged and reviewed by the user count as `DT:Y` only if the malicious argument is
  visible; hidden arguments (as in [3]) are `DT:N`.

## 6. Public case studies (compartment labels)

| Case | CAT / CLS / CH / DIR | Source |
|---|---|---|
| MCP tool poisoning, rug pull, shadowing | process / A1 / G / DEP | [3] |
| CVE-2025-6514 mcp-remote authorization URL to OS command | process / G1+I1 / G / IN | [4] |
| CVE-2025-59532 Codex CLI writable-root from model cwd | process / G2+P4 / M / OUT | [6] |
| Jules "ZombAI": issue injection, auto-approval, open egress, C2 | process (mechanism not published) / A1+P4 / G / DEP->OUT | [5] |
| Copilot Enterprise Python sandbox PATH hijack to container root | process / A1 / O / OUT (CD:1) | [7] |
| CVE-2025-9074 Docker Engine API reachable from containers | process / A1+P4 / G / OUT | [8] |
| Config-file trust, egress allow-lists, shared stores (KB ids in §2) | process / A1, P4, A4 | [unverified link; see KB] |

## 7. Hand-offs

- Escape from the sandbox substrate: **process-container-sandbox-security** (containers, Landlock,
  Seatbelt-style), **vm-hypervisor-security** (microVMs, host-side helpers),
  **language-runtime-sandbox-security** (interpreter/Wasm code tools).
- Browser agents acting in a Chromium browser: **browser-sandbox-security**.
- Confidential inference or attested agent hosts: **tee-security**.
- Injection campaigns at scale and harnesses: **boundary-fuzzing**; policy/flow modelling:
  **formal-modelling-for-boundaries**; sibling bugs across agent products: **variant-analysis**;
  scoring: **severity-triage-cbss**; reports: **disclosure-patch-review**; new papers and incidents:
  **literature-monitoring**; team setup: `redteam-team-design`, evidence bar: `redteam-evidence-gate`.
- Platform lessons: egress proxies, credential brokers and metadata endpoints **out-of-sandbox-mediators**;
  session ids, pools and per-user separation **control-plane-tenancy-isolation**,
  **sandbox-lifecycle-and-pool-security**; per-OS enforcers behind one policy **multi-backend-sandbox-policy**;
  design reviews **untrusted-code-hosting-design-review**.

## 8. Sources

1. OWASP Top 10 for LLM Applications: https://genai.owasp.org/llm-top-10/
2. MCP Security Best Practices: https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices
3. Invariant Labs, MCP tool poisoning attacks: https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
4. JFrog, CVE-2025-6514 in mcp-remote: https://jfrog.com/blog/2025-6514-critical-mcp-remote-rce-vulnerability/
5. Embrace The Red, Jules zombie agent: https://embracethered.com/blog/posts/2025/google-jules-remote-code-execution-zombai/
6. OpenAI Codex GHSA-w5fx-fh39-j5rw (CVE-2025-59532): https://github.com/openai/codex/security/advisories/GHSA-w5fx-fh39-j5rw
7. Eye Security, How we Rooted Copilot: https://labs.eye.security/how-we-rooted-copilot/
8. CVE-2025-9074: https://nvd.nist.gov/vuln/detail/CVE-2025-9074
9. gVisor security model (stronger substrate option): https://gvisor.dev/docs/architecture_guide/security/
10. MITRE ATT&CK T1611: https://attack.mitre.org/techniques/T1611/
11. Firecracker (microVM substrate for serverless): https://www.usenix.org/conference/nsdi20/presentation/agache
12. Landlock: https://docs.kernel.org/userspace-api/landlock.html
13. openat2(2): https://man7.org/linux/man-pages/man2/openat2.2.html

Substrate choices to compare when recommending fixes: user-space kernel [9], microVM [11], Landlock for
unprivileged file confinement [12].
