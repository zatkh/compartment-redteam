---
name: variant-analysis
user-invocable: false
description: >
  Turn one confirmed boundary bug into a ranked set of variant hypotheses and checked results: other paths to
  the same root cause, the same class at other gates of the same component, the same class in other
  implementations of the same form (for example a GHCB bug class checked against TDX GHCI and Arm CCA RSI),
  other forms of the same category, and regressions. Uses the compartment model (class, family, form, reach),
  the sandbox-vuln-kb variant tooling (`kbq.py variants`, `ckb.py search/matrix`, MCP `kb_variants`), patch
  diffing, and syntactic/semantic code queries, and records every hypothesis as an embargoed hunt. Use it
  immediately after a finding is confirmed or a relevant advisory is published. Do NOT use it to find the first
  bug (use trust-boundary-interface-audit or boundary-fuzzing), to score (use severity-triage-cbss) or to judge
  whether a vendor fix is complete for the original bug (use disclosure-patch-review).
---

# Variant analysis

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `variant-analysis.internal.md` from it.

## 1. Scope and mental model

- **Why it pays.** Project Zero found that 25% of the in-the-wild 0-days detected in 2020 were closely
  related to previously disclosed bugs [1], and that at least 9 of the 18 in-the-wild 0-days disclosed in the
  first half of 2022 were variants of previously patched bugs [2]. Its definitions are the ones to use: a
  patch is *correct* if it fixes the bug fully and *comprehensive* if it covers every variant [1].
- **What "same bug" means here.** Two bugs are variants when they share the compartment-model **class**
  (mechanism) and the **violated assumption**, not when they share an outcome. The YAML gives the axes:
  `category` -> `family` -> TEE `form` and `implementation` (facets `isolation_root`, `reach`, `untrusted`,
  `memory_protection`, `attestation`) -> component.
- **Five variant axes, in order of yield.**
  1. Same code, other paths to the root cause (incomplete fix; the PoC path is blocked, the root cause is
     not [2]).
  2. Same component, same class at other gates (sibling handlers, sibling ioctls, sibling hypercall leaves).
  3. Same form, other implementations exposing the analogous interface (cross-implementation analogue).
  4. Same category, other forms whose facets keep the precondition true (for example any TEE form whose
     resource manager injects events: E-class applies to every TEE form by R1).
  5. Regressions: the fix was right and later undone (WebKit CVE-2022-22620 was fixed in 2013, reintroduced
     in 2016 and exploited in 2022 [2]).
- **Archetype gate.** A class only transfers where the archetype allows it: E1-E4 only to Shield targets or
  Contain targets with a malicious backend or driver domain (R1); A1 impact transfers by `reach` (R2).

## 2. Where it applies (by compartment category)

| Category | Typical seed | Cross-implementation analogues to check | Public example |
|---|---|---|---|
| process | runtime acts on a leaked fd or path (A1/G2) | other OCI runtimes and shims; other entry points of the same runtime (`exec`, `run`, hooks) | runc CVE-2019-5736 then the leaked-fd class in GHSA-xr7r-f8xq-vfvv [6][7] |
| vm | device-model parse bug (G1/G3) | the same device or spec in QEMU, Firecracker, Cloud Hypervisor, crosvm, Xen backends | XSA-479: an XSA-254-era isolation fix left guest-internal isolation incomplete [8] |
| tee (confidential-vm) | host-controlled hypercall reply or event (G4/E2) | GHCB/#VC (SEV-SNP) <-> GHCI TDG.VP.VMCALL/#VE (TDX) <-> RSI (CCA) <-> pKVM hypercalls | WeSee (#VC on SEV-SNP) then Heckler (interrupts on SEV-SNP and TDX) [9][10] |
| tee (any form) | mitigation for a physical or substrate class | every implementation sharing the memory-protection facet | BadRAM boot-time alias checks later bypassed at runtime by Battering RAM [11][12] |
| tee (secure-world) | TA acting on caller-supplied normal-world pointers (A1) | other TEE OSes and TAs with normal-world reach | Boomerang confirmed on four TEE platforms [13] |
| language | host-function bounds or JIT invariant (G1/P5) | other engines' equivalents; other tiers of the same engine | Chromium rates tier-disagreement bugs as security bugs [14] |
| control plane / multi-tenant | authorisation evaluated against the wrong scope (A4) | sibling endpoints of the same check | incus GHSA-92jx-73cc-wf5v, an incomplete fix of GHSA-pf5w-m8m6-5265 [15] |

### Cross-implementation analogue table (TEE interfaces, from the YAML `implementations`)

| Concept | SEV-SNP | TDX | CCA | pKVM | SGX / Keystone / VBS enclave | TrustZone-A / VTL1 |
|---|---|---|---|---|---|---|
| guest-to-host call | VMGEXIT with GHCB [16] | TDG.VP.VMCALL (GHCI) [17] | RSI to RMM [18] | hypercalls | OCALL / edge call / enclave export | RPC to normal world / secure call |
| host-injected event | #VC, interrupts | #VE, interrupts | interrupts and exits mediated by RMM | host-controlled interrupts | AEX, page faults | normal-world SMC entry and scheduling |
| shared memory | shared (unencrypted) pages, GHCB page | shared GPAs | NS (unprotected) IPA range | virtio over shared memory | untrusted host-process memory | TA shared buffers |
| host-to-monitor | ASP commands, RMP updates | SEAMCALL | RMI | host hypercalls | ENCLS / SBI / host APIs | SMC to TEE OS |
| attestation evidence | ASP attestation report | TD quote (GHCI GetQuote) | realm attestation token | remote (per AVF) | SGX quote / Keystone report / VBS report | none architectural (TrustZone-A) / remote (VTL1) |

Read a seed bug as "concept x class" (for example "guest-to-host call x G4 reply trusted") and check that
cell in every other column. Specs to diff: AMD GHCB [16], Intel GHCI [17], Arm RMM (RSI/RMI) [18].

## 3. Hunt checklist

### 3.1 Characterise the seed (30 minutes, before any search)

1. **Root cause in one sentence** naming the assumption ("the handler trusts the length in the shared page
   after validating it once"). If you cannot write it, do root-cause analysis first (Project Zero RCA template
   [3]).
2. **Label it**: class (primary + secondary), channel, direction, family, and for TEEs form, implementation
   and reach. Pre-label with `python compartment/scripts/ckb.py classify --family <f> --title "..." --impact
   "..."` and correct by hand.
3. **List the preconditions** the bug needs (attacker position, feature flags, configuration). Each one is
   a filter for where variants can exist.

### 3.2 Generate hypotheses with the KB

4. **Siblings and targets.** `python scripts/kbq.py variants <seed-id>` (seed must be tagged with interface
   and assumption) or `kbq.py variants --interface <i> --assumption <a>`; read *Known siblings*, *Targets to
   check (ranked)* and *Tools*. Add `--write` to create embargoed hunt records (private overlay when
   `SVKB_PRIVATE_DIR` is set, otherwise git-ignored `kb/findings/`). MCP: `kb_variants`.
5. **Same class, other families.** `python compartment/scripts/ckb.py search "<one-line root cause>" --type
   record --cls <code>` and `ckb.py search --type record --family <other-family> "<concept>"`.
6. **Under-represented cells.** `ckb.py matrix` shows class-family shares; a class the archetype allows but
   the corpus rarely shows for a family is a hunting lead, not evidence of absence (compartment skill
   guidance).
7. **Corpus caveat.** Corpus rows may still carry v0.1 labels (`CBSS:0.1`, `ARC:D`); read `ARC:D` as `ARC:S`
   with `reach: normal-world` (YAML `archetype_aliases`), and use v0.2 family names via `family_aliases`.

### 3.3 Axis 1: other paths to the same root cause (incomplete fix)

8. **Get the fix.** Source: the fix commit or the advisory patch (Xen ships patches with each XSA, e.g.
   `xsa479.patch` [8]). Binary only: diff the patched and unpatched builds with BinDiff, which exists to
   isolate fixes in vendor patches [4]; cross-version kernel binary diffing is also a detection technique in
   Bochspwn Reloaded [5].
9. **Ask what the fix guards**: the input value, the path, or the invariant? Fixes that guard one caller,
   one flag value or one size bound are the classic incomplete fixes (Project Zero cites a size check without
   a lower bound [2]).
10. **Enumerate every path to the sink** (callers, alternative entry points, error/retry paths, compat
    layers such as 32-bit entry points) and test each with the original trigger adapted.

### 3.4 Axis 2: same component, other gates

11. **Write the root cause as a query.** weggli for C/C++ without a build [19]; Coccinelle semantic patches
    for systems C [20]; CodeQL where a database exists, including multi-repository variant analysis across up
    to 1,000 repositories [21]; Semgrep rules for languages it covers [22].
12. **Triage hits by reachability** from the baseline attacker of this boundary (inventory columns), not by
    pattern similarity.

### 3.5 Axes 3 and 4: other implementations and forms

13. **Use the analogue table** (section 2). For each column: does the interface exist, who writes it, which
    component consumes it, and is the same assumption made? Diff the specs first, then the code.
14. **Check facets that change applicability**: `reach` (DEP findings), `memory_protection` (integrity or
    freshness classes), `untrusted` (whether the attacker position is even in model, rule R5). BadRAM
    reported TDX and scalable SGX already had alias checking while SEV-SNP did not [11]; facts like this
    decide where a physical variant is worth testing.
15. **Contain targets**: the same spec (virtio, vsock, 9p, FUSE) is implemented by several VMMs; the same
    OCI spec by several runtimes. Test the seed's trigger against each implementation's version of the gate.

### 3.6 Axis 5: regressions

16. **Turn every confirmed fix into a regression test** in the project's tree or in your harness corpus;
    re-run on new releases (literature-monitoring flags new releases).
17. `git log -S'<guard>'` on the fixed file: if a later refactor removed or moved the guard, test again
    (the WebKit zombie bug pattern [2]).

### 3.7 Record results

18. **Every hypothesis becomes a hunt record** (`kbq.py variants --write` or by hand): target, hypothesis,
    `inspired_by: [<seed>]`, interface, violated_assumption, layer, tools, `state` in {hypothesis,
    investigating, confirmed, rejected}, `embargoed: true`, evidence.
19. **Rejected is a result.** Write why the assumption does not hold (the check exists at file:line, the
    attacker cannot reach the gate, the facet differs). This prevents re-hunting.
20. **Confirmed variants** link back with the KB relation `variant_of` (KB vocabulary) and go to
    severity-triage-cbss and disclosure-patch-review. Public records only after disclosure.

## 4. Tools and harnesses

| Tool | Link | Good for | Licence (if stated) |
|---|---|---|---|
| `kbq.py variants` / MCP `kb_variants` | sandbox-vuln-kb | siblings, ranked targets, tools; `--write` hunt records | KB |
| `ckb.py search` / `classify` / `matrix` | sandbox-vuln-kb compartment module | class-level analogues, silver labels, class-family coverage | KB |
| BinDiff | [4] | isolating fixes in vendor binary patches; Diaphora is a similar tool | Apache-2.0 [4] |
| weggli | [19] | AST pattern search in C/C++ without building | Apache-2.0 [19] |
| Coccinelle | [20] | semantic patch matching in systems C | see site |
| CodeQL MRVA | [21] | one query over up to 1,000 GitHub repositories | GitHub terms |
| Semgrep | [22] | rule-based pattern search across many languages | see site |
| Project Zero RCA template | [3] | structured root-cause write-up before variant hunting | see site |

## 5. Severity notes

- Score each variant on its own vector; do not inherit the seed's tier. Fan-out, reach and the
  implementation's threat model can differ per column of the analogue table (R2, R5).
- A variant that needs a second undisclosed bug is `CX:1`; one that needs a weaker mitigation state than the
  default deployment is `AP:X` or `CD` lower, depending on what is missing.
- An incomplete fix re-opens the original impact: report it as its own issue linked to the original advisory
  (incus did exactly this for GHSA-92jx-73cc-wf5v [15]).
- Physical or substrate variants across TEEs: check vendor scope statements first; Battering RAM's authors
  report that Intel and AMD consider physical DRAM attacks out of scope for current products [12] (`TM:E`).

## 6. Public case studies

1. Project Zero 2020 review: 6 of 24 in-the-wild 0-days closely related to earlier public bugs [1].
2. Project Zero 2022 mid-year: at least half of 18 in-the-wild 0-days were variants; examples of fixes that
   blocked a path but not the root cause [2].
3. WebKit CVE-2022-22620: fixed in 2013, regressed in 2016 [2].
4. XSA-479: incomplete IBPB on vCPU context switch; affects Xen versions with XSA-254 fixes backported [8].
5. incus GHSA-92jx-73cc-wf5v: authorisation evaluated against the requested project, incomplete fix [15].
6. WeSee and Heckler: event-injection class across SEV-SNP and TDX [9][10].
7. BadRAM to Battering RAM: boot-time alias checks bypassed by a runtime interposer [11][12].
8. Boomerang: one class confirmed across four TEE platforms [13].
9. runc: CVE-2019-5736 and the later leaked-fd breakouts in GHSA-xr7r-f8xq-vfvv [6][7].

## 7. Hand-offs

- Seed not yet understood at gate level -> **trust-boundary-interface-audit**.
- Generate inputs for a variant hypothesis -> **boundary-fuzzing**; invariant-level variants ->
  **formal-modelling-for-boundaries**.
- Score each confirmed variant -> **severity-triage-cbss**; report and review fixes ->
  **disclosure-patch-review**.
- Physical/substrate variants -> **hardware-side-channel-fault**; boot/measurement variants ->
  **firmware-boot-attestation-chain**; TEE specifics -> **tee-security**; VMM specifics ->
  **vm-hypervisor-security**; container runtimes -> **process-container-sandbox-security**.
- Feed new seeds automatically -> **literature-monitoring**; KB internals -> **sandbox-vuln-kb**,
  **compartment-attack-surface**.

## 8. Sources

1. Project Zero, Déjà vu-lnerability (2020 year in review): https://projectzero.google/2021/02/deja-vu-lnerability.html
2. Project Zero, 2022 0-day in-the-wild exploitation so far: https://projectzero.google/2022/06/2022-0-day-in-wild-exploitationso-far.html
3. Project Zero root cause analyses and template: https://googleprojectzero.github.io/0days-in-the-wild/rca.html
4. BinDiff: https://github.com/google/bindiff
5. Bochspwn Reloaded: https://j00ru.vexillium.org/papers/2018/bochspwn_reloaded.pdf
6. NVD CVE-2019-5736 (runc): https://nvd.nist.gov/vuln/detail/CVE-2019-5736
7. runc GHSA-xr7r-f8xq-vfvv (Leaky Vessels): https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv
8. Xen XSA-479: https://xenbits.xen.org/xsa/advisory-479.html
9. WeSee: https://arxiv.org/abs/2404.03526
10. Heckler: https://arxiv.org/abs/2404.03387
11. BadRAM: https://badram.eu/
12. Battering RAM: https://batteringram.eu/
13. Boomerang (NDSS 2017): https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/boomerang-exploiting-semantic-gap-trusted-execution-environments/
14. Chromium severity guidelines: https://chromium.googlesource.com/chromium/src/+/main/docs/security/severity-guidelines.md
15. incus GHSA-92jx-73cc-wf5v: https://github.com/lxc/incus/security/advisories/GHSA-92jx-73cc-wf5v
16. AMD GHCB standardization (56421): https://github.com/AMDESE/AMDSEV/blob/main/docs/56421-Guest_Hypervisor_Communication_Block_Standardization.pdf
17. Intel TDX GHCI 1.0: https://cdrdv2-public.intel.com/726790/TDX%20Guest-Hypervisor%20Communication%20Interface_1.0_344426_004.pdf
18. Arm CCA RMM specification (RSI/RMI): https://developer.arm.com/documentation/den0137/latest
19. weggli: https://github.com/weggli-rs/weggli
20. Coccinelle: https://coccinelle.gitlabpages.inria.fr/website/
21. CodeQL multi-repository variant analysis: https://docs.github.com/en/code-security/concepts/code-scanning/multi-repository-variant-analysis
22. Semgrep docs: https://semgrep.dev/docs/
