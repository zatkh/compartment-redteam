---
name: browser-sandbox-security
user-invocable: false
description: >
  Hunt logical trust-boundary bugs in Chromium-family browsers (Chrome, Edge and other Chromium
  derivatives) using only public Chromium documentation: the OS-level renderer sandbox, Mojo IPC from a
  compromised renderer into the browser and other privileged processes, site isolation, and the V8
  in-process heap sandbox. Use it when the attacker is web content or an already-compromised renderer and
  the target is the browser process, a more privileged utility/GPU process, another site, or memory outside
  the V8 sandbox. Do NOT use it for generic OS sandbox mechanics (process-container-sandbox-security), for
  JIT/verifier logic in JavaScript or Wasm engines considered alone (language-runtime-sandbox-security),
  or for in-process library sandboxing such as RLBox (intra-process-compartment-security).
---

# Browser sandbox security (Chromium architecture, public sources)

Authorised research only: test builds you own, follow Chromium's public reporting process, no
weaponised exploit code.

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `browser-sandbox-security.internal.md` from it
(Edge-specific material lives only there; this file contains public Chromium material only).

## 1. Scope and mental model

| Model field | Value | Note |
|---|---|---|
| Category | `process` for the renderer sandbox (family `process-browser-renderer`, domain `browser`); `language` for V8 sandbox bypasses | pick the mechanism that the bug defeats |
| Archetype | `C` Contain | the browser process brokers for sandboxed renderers |
| Directions | `OUT` (renderer to browser/OS), `LAT` (site to site, i.e. site-isolation bypass), `DEP` (browser acts for the renderer on a renderer-chosen object) | |
| Dominant classes | `G2` provenance (renderer-supplied origin, handle or path trusted), `G3` message order/lifetime (UAF after unexpected IPC order), `G5` caller identity, `A1` confused deputy, `P1` incomplete mediation (one IPC path checks, another does not) | memory-safety `I1` in the browser process is the payload of many of these |

Mental model: Chromium assumes the renderer can be fully compromised and builds defences for that case
[3]. The renderer runs in an OS sandbox whose design splits a privileged broker from restricted targets
[1]. Everything the renderer cannot do itself, it asks the browser to do over Mojo IPC, so the browser
must treat every message as attacker-controlled and validate in the more privileged process [2]. Site
isolation puts different sites in different renderer processes, so a compromised renderer should only hold
its own site's data [4]. Inside the renderer, the V8 sandbox assumes an attacker who can already corrupt
memory inside the V8 heap region and tries to stop that from spreading to the rest of the process [5].

Three boundaries, three questions:
1. Renderer -> browser: can a compromised renderer make the browser act outside what that renderer's
   site is entitled to? (`G2`/`G5`/`A1`)
2. Site -> site: can it read or act as another site? (`LAT`, site isolation, [3][4])
3. V8 heap -> process: can in-sandbox corruption reach out-of-sandbox memory? (`language`, [5])

## 2. Attack surface map

| Interface | Untrusted side | Typical bug classes | Public example |
|---|---|---|---|
| Mojo interfaces exposed to renderers | compromised renderer | `G2`, `G3`, `G5`, `I1` | CVE-2021-30633: Indexed DB use-after-free reachable from a compromised renderer, sandbox escape [11]; listed in CISA KEV [16] |
| Handle and shared-memory passing over Mojo | renderer or utility process | `G2`, `O2` | CVE-2025-2783: incorrect handle in Mojo on Windows allowed sandbox escape; Chromium severity High; in CISA KEV [10] |
| Renderer-supplied identity (origin, frame, URL, process) | compromised renderer | `G5`, `A1` | compromised-renderer doc lists what the browser must enforce itself [3] |
| Cross-site data in a renderer | other site's renderer | `LAT`, `P1` | site isolation threat model [4] |
| OS sandbox policy (tokens, job objects, integrity levels on Windows; namespaces + seccomp-BPF on Linux) | renderer code | `P1`, `P4`, `P5` | sandbox design [1]; Linux primitives [13][14]; AppContainer as a Windows primitive (check which processes use it) [15] |
| V8 sandbox (pointer tables, out-of-sandbox objects) | JS/Wasm in renderer | `G2`, `P1` | V8 sandbox design and threat model [5] |
| GPU, network, utility processes | renderer via IPC | same as Mojo rows | sandbox design covers per-process policies [1] |

## 3. Hunt checklist

1. **Inventory renderer-reachable Mojo interfaces.** List interfaces bound for renderer/frame hosts; for
   each method record which arguments carry identity (origin, frame id, URL), handles, sizes, or
   ordering assumptions. Mojo security guidance says to validate untrusted input in the privileged process
   and to reject malformed messages explicitly [2]. Tool: source grep of `.mojom` + binder maps.
2. **Identity never from the renderer.** For each privileged action, check the browser derives the
   origin/site from its own state, not from a message field [2][3]. Confirm: patch a debug renderer
   build to send another origin; expect a bad-message kill. Class `G5`/`A1`.
3. **Handles and shared memory.** For each handle-carrying message: is the handle type checked, is
   ownership transferred or duplicated, and can the renderer cause the browser to send it a more
   privileged handle (the CVE-2025-2783 shape [10])? Class `G2`/`O2`.
4. **Message order and object lifetime.** Enumerate the state machine behind each interface; send
   messages out of order, after disconnect, re-entrantly from callbacks. UAF in a browser-process object
   (CVE-2021-30633 [11]) is the typical outcome. Tool: MojoLPM [9]. Class `G3`.
5. **Alternate paths.** If one IPC enforces a permission check, look for a second interface, legacy IPC
   or navigation path that reaches the same capability without it. Class `P1`.
6. **Site isolation coverage.** Check every way a renderer can obtain cross-site data the compromised-
   renderer doc says must be protected (cookies, storage, credentials, cross-origin responses) [3][4].
   Class `LAT`/`P1`.
7. **V8 sandbox.** Assume arbitrary read/write inside the sandbox region, then hunt for out-of-sandbox
   pointers, table-index confusion, and trusted objects writable from inside [5]. Tool: Fuzzilli for
   reaching engine bugs [7]; then a sandbox-testing harness per the V8 blog [5].
8. **OS sandbox policy diffs.** Compare per-process sandbox policies (renderer vs utility vs GPU) across
   platforms [1]; on Linux confirm namespaces and seccomp-BPF actually applied [13][14]. Class `P4`.
9. **Build for evidence.** Reproduce with an ASan build [8]; attach a minimal test and the exact
   threat-model statement your bug violates [3][5].
10. **Rate and report.** Use Chromium's severity guidelines [6] (a renderer-precondition sandbox escape
    is usually rated below a full chain; CVE-2025-2783 was rated High [10]) and the public reporting page
    [12].

## 4. Tools and harnesses

| Tool | Link | Good for | Licence |
|---|---|---|---|
| MojoLPM | [9] | structure-aware fuzzing of Mojo interfaces as a compromised renderer would call them | Chromium |
| Fuzzilli | [7] | JavaScript engine fuzzing (renderer foothold, V8 sandbox pressure) | see repo |
| Chromium ASan builds | [8] | memory-error evidence for IPC handlers | Chromium |
| Mojo security guidance | [2] | review checklist for IPC handlers | - |
| Compromised-renderer doc | [3] | statement of what must hold when the renderer is hostile | - |
| KB tools | `sandbox-vuln-kb` skill | `kbq.py variants CVE-2025-2783`, `kbq.py variants CVE-2021-30633` | - |

## 5. Severity notes (CBSS v0.2)

- Renderer -> browser escape: `CAT:process/ARC:C/DIR:OUT/OL:C`, `F:1` (the user's browser profile and
  account) unless it also yields OS-level privilege beyond the user. If it needs a separate renderer bug,
  set `CX:1` (or `AP:X` when the foothold is assumed); this mirrors Chromium's own guidelines, which treat
  the renderer-compromise precondition as a mitigating factor [6].
- Site-isolation bypass: `DIR:LAT`, `OL:A` (cross-site data) at `F:2` (other sites in the profile).
- V8 sandbox bypass: `CAT:language/ARC:C/DIR:OUT`, `OL:C` within the renderer process, `CD:1` (OS sandbox
  still stands) -> it is a link in a chain, not an escape.
- `TM`: findings that the compromised-renderer doc lists as known gaps are `TM:G` or excluded; check the
  doc before scoring [3].
- `DT`: Mojo bad-message kills are an existing monitor; an exploit that triggers them is `DT:Y`.

## 6. Public case studies

1. CVE-2025-2783: Mojo incorrect-handle sandbox escape on Windows, exploited in the wild (KEV) [10].
2. CVE-2021-30633: Indexed DB UAF used as a sandbox escape from a compromised renderer [11]; in KEV [16].
3. Site isolation: process-per-site as the defence against compromised renderers and Spectre [4].
4. V8 sandbox: in-process heap sandbox with its own attacker model [5].
5. Chromium sandbox design: broker/target split and per-OS mechanisms [1].

## 7. Hand-offs

- JIT, interpreter and Wasm engine bugs as such: **language-runtime-sandbox-security**.
- OS primitives under the renderer (tokens, AppContainer, seccomp, namespaces): **process-container-sandbox-security**.
- In-process library sandboxing (RLBox, Wasm-based SFI): **intra-process-compartment-security**.
- Browser agents and AI features acting on pages: **ai-agent-sandbox-security**.
- IPC state-machine modelling: **formal-modelling-for-boundaries**; Mojo harnesses: **boundary-fuzzing**;
  siblings: **variant-analysis**; scoring: **severity-triage-cbss**; reports: **disclosure-patch-review**.

## 8. Sources

1. Chromium sandbox design: https://chromium.googlesource.com/chromium/src/+/main/docs/design/sandbox.md
2. Mojo security guidance: https://chromium.googlesource.com/chromium/src/+/main/docs/security/mojo.md
3. Compromised renderers: https://chromium.googlesource.com/chromium/src/+/main/docs/security/compromised-renderers.md
4. Site isolation: https://www.chromium.org/Home/chromium-security/site-isolation/
5. The V8 sandbox: https://v8.dev/blog/sandbox
6. Chromium severity guidelines: https://chromium.googlesource.com/chromium/src/+/main/docs/security/severity-guidelines.md
7. Fuzzilli: https://github.com/googleprojectzero/fuzzilli
8. Chromium ASan: https://chromium.googlesource.com/chromium/src/+/main/docs/asan.md
9. MojoLPM: https://chromium.googlesource.com/chromium/src/+/master/mojo/docs/mojolpm.md
10. CVE-2025-2783: https://nvd.nist.gov/vuln/detail/CVE-2025-2783
11. CVE-2021-30633: https://www.cve.org/CVERecord?id=CVE-2021-30633
12. Reporting Chromium security bugs: https://www.chromium.org/Home/chromium-security/reporting-security-bugs/
13. namespaces(7): https://man7.org/linux/man-pages/man7/namespaces.7.html
14. Seccomp BPF: https://docs.kernel.org/userspace-api/seccomp_filter.html
15. AppContainer isolation (Windows primitive used by some sandboxes): https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation
16. CISA Known Exploited Vulnerabilities catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
