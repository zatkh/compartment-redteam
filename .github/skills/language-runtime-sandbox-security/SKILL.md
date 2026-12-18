---
name: language-runtime-sandbox-security
user-invocable: false
description: >
  Hunt sandbox escapes in language and runtime sandboxes where a compiler, JIT, verifier or interpreter
  enforces isolation inside one process (category language, archetype Contain, direction OUT): WebAssembly
  runtimes (Wasmtime and others), the Linux eBPF verifier, JavaScript engines and the V8 heap sandbox, and
  interpreter-level sandboxes (vm2-style JS sandboxes, Python code sandboxes). Focus on JIT/codegen and
  verifier logic bugs and on the host-call boundary (Wasm imports, WASI, host functions). Use it when the
  guarantee comes from code validation or code generation rather than from the OS or hardware. Do NOT use
  it for the Chromium renderer/IPC boundary (browser-sandbox-security), for in-process compartments built
  on MPK/CHERI/SFI frameworks such as RLBox (intra-process-compartment-security), or for AI-agent code
  interpreters as products (ai-agent-sandbox-security, which calls this skill for the runtime layer).
---

# Language and runtime sandbox security

Authorised research only; report to the runtime's security contact or the kernel security team.
No weaponised exploit code here.

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `language-runtime-sandbox-security.internal.md` from it.

## 1. Scope and mental model

| Model field | Value | Note |
|---|---|---|
| Category | `language` | Wasm, JS isolates and heap sandboxes, eBPF, interpreters |
| Archetype | `C` Contain | the embedder/kernel is more privileged than the guest code |
| Direction | `OUT` (guest code to embedder memory or kernel) ; `LAT` (instance to instance in pooled runtimes) | |
| Families | `language-wasm-runtime`, `language-sandbox` | |
| Dominant classes | `P1` incomplete mediation (verifier/codegen accepts an unsafe program), `G1` shape at host calls, `G2` provenance (guest pointer/offset/handle into host memory), `O1` double fetch from guest linear memory, `I1` memory bugs inside the guest (stay inside unless chained), `S1` Spectre (often declared out of scope) | |

Mental model: these sandboxes are proofs that the runtime checks or compiles in. A bug is a place where
the proof is wrong (verifier/codegen logic) or where the proof stops (host calls, imports, out-of-sandbox
objects). The Wasm design isolates modules from the host and confines them to declared APIs, but does not
stop memory-safety bugs inside a module's own linear memory [1]. Lehmann et al. show that C/C++ compiled
to Wasm loses familiar mitigations, so in-module exploitation is easier, while the host boundary is still
the escape target [3]. The eBPF verifier simulates every path, tracks register types and value ranges, and
prunes equivalent states for speed [6]; pruning and range-tracking errors are classic escape roots [9][10].
Interpreter sandboxes built from language reflection (vm2-style) are not isolation boundaries in the
model's sense: CVE-2026-22709 bypassed vm2's callback sanitisation to run arbitrary code [12].

## 2. Attack surface map

| Interface | Untrusted side | Typical bug classes | Public example |
|---|---|---|---|
| Wasm codegen (JIT/AOT) bounds and address computation | Wasm module | `P1` | CVE-2023-26489: Cranelift x86_64 computed a 35-bit effective address instead of 33-bit, giving guest OOB read/write up to ~34 GiB from linear memory [11] |
| Wasm runtime guard regions, pooling allocator | Wasm module | `P1`, `LAT` | same advisory: OOB could hit other instances when pooling [11] |
| Host functions / imports / WASI | Wasm module | `G1`, `G2`, `O1`, `A1` | host functions run outside the sandbox with embedder privileges, so they must validate every guest-supplied value; Wasm confines modules to the APIs the host grants [1] |
| Wasm in-module memory safety | input to the module | `I1` (stays inside), amplifies to escape only via host calls | binary security of Wasm [3] |
| Verified/translated Wasm compilers | Wasm module | `P1` | provably safe sandboxing (vWasm, rWasm) shows a verification route [4] |
| eBPF verifier (range tracking, pruning, pointer types) | process able to load BPF | `P1` -> `P5` kernel R/W | CVE-2023-2163: path-pruning bug, LPE and container escape, found by Buzzer [9][10] |
| JS engine JIT and V8 sandbox | web/JS content | `P1`, `G2` | V8 sandbox threat model [7]; Fuzzilli [8] |
| Interpreter sandboxes (vm2-style, Python AST sandboxes) | script author | `P1`, `A1` | CVE-2026-22709 vm2 promise-callback bypass [12]; smolagents and n8n escapes in KB (`CVE-2025-9959`, `CVE-2025-68613`) [unverified link; see KB] |

## 3. Hunt checklist

1. **Write the runtime's safety invariant per boundary.** Wasm: every load/store address is within linear
   memory or traps [1]; host calls validate every guest offset/length [2]. eBPF: every accepted program's
   memory accesses are within the regions its register types allow [6]. Keep these as oracles.
2. **Codegen address-mode folding.** In each backend, find lowering rules that fold extends, shifts or
   adds into machine addressing modes; check truncation to 32 bits happens before the base add
   (CVE-2023-26489 pattern [11]). Confirm: differential execution vs. an interpreter and with
   explicit bounds checks forced on [11]. Tool: wasm-tools (`wasm-smith`) for generation [5]. Class `P1`.
3. **Guard-region assumptions.** List configurations that remove explicit bounds checks in favour of
   guard pages; compute the maximum reachable offset per instruction form and compare with the guard size
   [2][11]. Class `P1`; `LAT` when pooled instances are adjacent.
4. **Host-call boundary.** For every import/host function: copy-then-validate guest buffers (no second
   read from linear memory), bound lengths by the guest memory size, never return host pointers, and
   check handle/resource ownership per instance. Class `G1`/`G2`/`O1`.
5. **WASI/capability scope.** Check preopened directories and sockets: path resolution must stay under
   the preopen (`..`, symlinks, absolute paths). Treat this like a container path audit. Class `G2`.
6. **eBPF verifier logic.** Target range tracking (signed/unsigned/32-bit sub-registers), pointer
   arithmetic rules, and state pruning/precision tracking [6]. Confirm: Buzzer-style oracle that writes a
   marker through a pointer the verifier proved in-bounds and checks it landed in the map [9][10].
   Check whether unprivileged BPF is reachable in the deployment (sets `AP`).
7. **JS engines.** Use Fuzzilli for engine bugs [8]; then evaluate each against the V8 sandbox model:
   does the bug escape the sandbox region or only corrupt in-sandbox objects [7]? Hand IPC follow-ups to
   browser-sandbox-security.
8. **Interpreter sandboxes.** Enumerate every path from guest objects to host objects: prototypes,
   callbacks, promises, exceptions, proxies, dunder attributes, imports. One unsanitised path is an escape
   (`P1`). Recommend real isolation (process/VM) instead of patching [12].
9. **Spectre scope.** Record whether the runtime claims Spectre mitigations for bounds checks and table
   accesses [2]; `S1` findings are in-model only where claimed (R5).
10. **Verification gaps.** Where a verified pipeline exists (vWasm/rWasm [4]), look at the unverified
    edges: runtime, loader, host calls, and the spec-to-implementation assumptions.

## 4. Tools and harnesses

| Tool | Link | Good for | Licence |
|---|---|---|---|
| wasm-tools (incl. module generation/mutation, validation) | [5] | generating valid modules, differential testing | see repo |
| Wasmtime security docs | [2] | runtime's declared defences and scope | - |
| Buzzer | [9][13] | eBPF verifier logic fuzzing with runtime oracles | see repo |
| Fuzzilli | [8] | JS engine fuzzing | see repo |
| OSS-Fuzz | [14] | continuous fuzzing infrastructure for runtimes | see repo |
| syzkaller (BPF syscall descriptions) | [15] | kernel-side BPF syscall surface | see repo |
| KB tools | `sandbox-vuln-kb` skill | `kbq.py variants CVE-2026-22709` | - |

## 5. Severity notes (CBSS v0.2)

- Vector: `CBSS:0.2/CAT:language/ARC:C/...`.
- Wasm runtime escape in a server embedder: `OL:C` over the embedder process. `F:2` if the embedder hosts
  many tenants in one process (pooling), else `F:1`. `CD` counts any OS/VM sandbox around the embedder.
- eBPF verifier bypass: the "compartment" is the BPF program and the protected side is the kernel:
  `OL:C F:3` before reductions. `AP:X` if loading BPF needs privileges not given to the baseline attacker
  in that deployment.
- In-module bugs (`I1`) without a host-boundary effect: `OL:P` at most, inside the guest.
- V8 sandbox bypass alone: a link (`CD:1` because the OS sandbox stands).
- `TM`: vm2-style sandboxes rarely declare a security model strong enough to be in-model; record `TM:G`
  and recommend process/VM isolation. Spectre: `TM:E` unless the runtime claims mitigations [2].
- `DT`: Wasm OOB that silently hits mapped memory is `DT:N`; the CVE-2023-26489 advisory notes embedders
  cannot reliably detect exploitation [11].

## 6. Public case studies

1. CVE-2023-26489 (GHSA-ff4p-7xrq-q5r8): Cranelift address-mode bug, guest OOB read/write [11].
2. CVE-2023-2163: eBPF verifier path-pruning bug found by Buzzer [9][10].
3. CVE-2026-22709: vm2 sandbox escape via unsanitised `Promise` callbacks [12].
4. Everything Old is New Again: binary security of WebAssembly (USENIX Security 2020) [3].
5. Provably-safe multilingual sandboxing with WebAssembly (USENIX Security 2022) [4].
6. The V8 sandbox design and threat model [7].

## 7. Hand-offs

- Chromium IPC and renderer escapes after a V8 bug: **browser-sandbox-security**.
- RLBox/Wasm-as-SFI inside native apps, MPK/CHERI: **intra-process-compartment-security**.
- Code-interpreter tools in agents: **ai-agent-sandbox-security**.
- eBPF as a container-escape vector: **process-container-sandbox-security**.
- Verifier/codegen modelling: **formal-modelling-for-boundaries**; differential harnesses:
  **boundary-fuzzing**; siblings of a codegen bug in other backends: **variant-analysis**;
  scoring: **severity-triage-cbss**.

## 8. Sources

1. WebAssembly security: https://webassembly.org/docs/security/
2. Wasmtime security: https://docs.wasmtime.dev/security.html
3. Lehmann et al., Everything Old is New Again: Binary Security of WebAssembly: https://www.usenix.org/system/files/sec20-lehmann.pdf
4. Bosamiya et al., Provably-Safe Multilingual Software Sandboxing using WebAssembly: https://www.usenix.org/conference/usenixsecurity22/presentation/bosamiya
5. wasm-tools: https://github.com/bytecodealliance/wasm-tools
6. eBPF verifier (kernel docs): https://docs.kernel.org/bpf/verifier.html
7. The V8 sandbox: https://v8.dev/blog/sandbox
8. Fuzzilli: https://github.com/googleprojectzero/fuzzilli
9. Introducing Buzzer (Google Security Blog): https://security.googleblog.com/2023/05/introducing-new-way-to-buzz-for-ebpf.html
10. CVE-2023-2163 deep dive: https://bughunters.google.com/blog/a-deep-dive-into-cve-2023-2163-how-we-found-and-fixed-an-ebpf-linux-kernel-vulnerability
11. Wasmtime GHSA-ff4p-7xrq-q5r8 (CVE-2023-26489): https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-ff4p-7xrq-q5r8
12. CVE-2026-22709 (vm2): https://nvd.nist.gov/vuln/detail/CVE-2026-22709
13. Buzzer repository: https://github.com/google/buzzer
14. OSS-Fuzz: https://github.com/google/oss-fuzz
15. syzkaller: https://github.com/google/syzkaller
