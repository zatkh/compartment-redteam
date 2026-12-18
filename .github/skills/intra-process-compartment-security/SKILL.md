---
name: intra-process-compartment-security
user-invocable: false
description: >
  Hunt lateral (LAT) trust-boundary bugs between compartments that share one address space (category
  intra, archetype Intra): protection-key systems (Intel MPK/PKU and the Linux pkeys API), CHERI
  capabilities, software fault isolation (RLBox, LFI, Wasm-as-SFI), and compartments built inside an
  enclave or trusted application. Covers gate provenance, shared-buffer races, protection-state
  tampering (WRPKRU gadgets), kernel-as-deputy bypasses (syscalls, signals) and capability delegation and
  revocation. Frames findings with the owner's dispersed-compartments model. Use it when two components
  with different trust run in one process or one enclave. Do NOT use it for the enclave/TEE boundary
  itself (tee-security), for Wasm/eBPF/JS runtimes as standalone sandboxes
  (language-runtime-sandbox-security), or for process sandboxes (process-container-sandbox-security).
---

# Intra-process (in-address-space) compartment security

Authorised research only: test code you own or are permitted to test; coordinated disclosure; no
weaponised exploit code.

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `intra-process-compartment-security.internal.md` from it.

## 1. Scope and mental model

| Model field | Value | Note |
|---|---|---|
| Category | `intra` | MPK/PKU, CHERI, SFI/RLBox, compartments inside enclaves or TAs |
| Archetype | `I` Intra | same address space; trust set per component; possibly mutual distrust |
| Direction | `LAT` (peer to peer); `DEP` when the kernel or a runtime acts for a compartment | |
| Family | `intra-isolation` (aliases `mpk-cheri-sfi`, `library-sandbox`) | |
| Dominant classes | `G2` provenance (pointer/capability/handle crossing a gate), `G5` gate entry and caller identity, `O1` shared-buffer TOCTOU, `O2` ownership of shared regions, `P1` monitor bypass via the kernel, `P2` protection-state tampering, `A3` delegation, inheritance and revocation | R1: `E*` classes do not apply unless the attacker controls the victim's environment |

Framing from the owner's thesis (Tarkhani, PhD thesis, University of Cambridge, "Secure Programming with
Dispersed Compartments"; no URL): processing sensitive data in one large compartment lets an attacker who
exploits a less secure part, a compromised third-party library, a misused privileged function, unsafe code
linked into a memory-safe program, or a compromised thread reach data owned by others (thesis §2.2.6).
Dispersed compartments are isolation units of threads plus arbitrary system objects that can span address
spaces and privilege levels, use hardware memory protection for in-address-space isolation, and change
their trust boundary at run time (thesis §1.2). Their properties give the invariants to test:

| Thesis property (§3.3) | Invariant you test | Class when broken |
|---|---|---|
| P0 compartments hold threads and arbitrary objects | every sensitive object has exactly one owning compartment | `O4` (object outside every compartment) |
| P1 no access without a sharing policy | no thread of C' touches C's object without a declared grant | `G2`, `O2`, `A4` |
| P2 enforcement without trusting the host kernel | the kernel cannot be used to bypass the policy | `P1` (kernel as deputy) |
| P3 owners change policy dynamically | only owners/authorities can grant, declassify, re-permission | `A3`, `O2` |
| P4 policy holds at all times, including at rest and on unexpected events | signals, faults, fork/clone, teardown do not reset or leak rights | `A3`, `L4`, `P1` |

Hardware reality check (thesis Table 3.4): Intel MPK and ARM memory domains both give 16 domains per
process; MPK's rights register (PKRU) is writable from user space while ARM's DACR is privileged. The
thesis notes that with only 16 domains, guessing domain identifiers is trivial, so they must not be
exposed to application code, and that any syscall that changes a privileged domain register is a
potential breach (it cites CVE-2013-6282) (thesis §3.1.1, §3.4.1).

## 2. Attack surface map

| Interface | Untrusted side | Typical bug classes | Public example |
|---|---|---|---|
| PKRU writes (`WRPKRU`, `XRSTOR`) | any code in the process | `P2` | pkeys(7): `WRPKRU` is unprivileged, so pkeys do not protect against an attacker who controls PKRU or can execute arbitrary instructions [2]; ERIM adds binary inspection to prevent circumvention [4] |
| Kernel interfaces that access memory on the process's behalf | compromised compartment calling syscalls | `P1` (kernel as deputy) | PKU Pitfalls: generic bypasses of PKU isolation that use intended kernel functionality agnostic of intra-process isolation [3] |
| Signal delivery | compartment that can raise or handle signals | `P1`, `A3` | pkeys(7): a signal handler runs with a fresh default set of key rights, restored on return [2] |
| Thread creation | compartment creating threads | `A3` | pkeys(7): threads inherit the parent's key rights at `clone` [2]; thesis: no implicit inheritance across fork/clone (§4.2.3) |
| Key lifecycle (`pkey_free` then reuse) | any library allocating keys | `L4`, `O2` | pkeys(7): the kernel allows freeing an in-use key; a later user may change permissions of unrelated memory [2] |
| SFI boundary values (RLBox tainted data, LFI host calls) | sandboxed library | `G1`, `G2`, `O1` | RLBox uses static information-flow types plus dynamic checks to stop unvalidated sandbox data reaching the host [5] |
| SFI verifier / instrumentation | sandboxed native code | `P1` | LFI verifies machine code and isolates loads, stores and jumps in-process [6] |
| CHERI capability flows across compartment interfaces | peer compartment | `G2`, `A3` | CHERI provides fine-grained memory protection and scalable software compartmentalisation [1]; thesis: capability revocation is expensive and hard to manage at scale (§4.1.1) |
| Compartments inside an enclave or TA | other in-enclave component or the host via edge calls | `G2`, `O1`, `G4` | Tale of Two Worlds: edge-call sanitisation bugs in enclave SDKs [8]; Iago return values [9] |
| Wasm-as-SFI linear memory | sandboxed module | `I1` inside, `G2` at host calls | Wasm does not stop memory bugs inside linear memory [10][13] |

## 3. Hunt checklist

1. **Draw the ownership map.** For every sensitive object (keys, tokens, model weights, page ranges,
   fds), name its owning compartment and every grant. Anything with no owner is `O4`; anything shared
   without a declared grant is a P1 breach. Tool: code review plus a runtime tracer of key/capability
   assignments.
2. **Gate inventory.** List every entry point into the protected compartment (trampolines, call gates,
   RLBox `invoke_sandbox_function`-style calls, CHERI sealed entry). For each: who may call, is the
   caller's identity checked, are arguments copied in before validation (`G5`, `G2`, `O1`).
3. **WRPKRU/XRSTOR gadget scan (MPK).** Disassemble every executable mapping, including JIT regions and
   unaligned offsets, for `WRPKRU`/`XRSTOR` byte sequences; check each is followed by a check that
   enforces the expected PKRU value [2][4]. Check W^X on code pages, otherwise gadgets can be written.
   Class `P2`.
4. **Kernel-as-deputy sweep (MPK).** For each syscall reachable from the untrusted compartment, ask
   whether the kernel will read/write protected pages for it (for example `/proc/self/mem`,
   `process_vm_*`, `mprotect`/`pkey_mprotect`, `mmap` over protected ranges, file I/O into protected
   buffers) [3]. Confirm: attempt the operation from the untrusted compartment in a test harness. Class
   `P1`. Mitigation reference: syscall filtering, at a cost [3].
5. **Signals.** Can the untrusted compartment install handlers, raise signals, or alter the signal frame
   (where PKRU is saved)? Is the handler's default-rights window reachable by attacker code [2]? Class
   `P1`/`A3`.
6. **Threads and fork.** Check rights at `clone`/`fork`: does a new thread or child inherit a
   compartment's rights it should not hold [2]? Class `A3`.
7. **Key and capability lifecycle.** Free-then-reuse of pkeys [2]; capability revocation on compartment
   exit (thesis §4.1.1); stale grants after teardown. Class `L4`/`A3`.
8. **RLBox-style SFI.** Grep for places where tainted values are unwrapped without verification, callbacks
   registered into the sandbox, and pointers returned from the sandbox and dereferenced on the host [5].
   Class `G2`/`O1`.
9. **LFI/NaCl-style SFI.** Review the machine-code verifier's accepted instruction set, reserved
   registers and guard sizes; fuzz it with generated instruction sequences [6]. Class `P1`.
10. **Inside enclaves/TAs.** Treat each in-enclave component as a compartment: check edge-call marshalling
    and pointer checks per component [8], Iago-style trust in host returns [9], and whether an
    in-enclave library can reach another component's secrets (thesis §2.2.6). Hand the outer TEE
    boundary to tee-security.
11. **Monitor integrity.** Where a monitor (kernel module, runtime, hypervisor) keeps labels or policies,
    check it is not mapped writable to any compartment (thesis public instance for `P2`).

## 4. Tools and harnesses

| Tool | Link | Good for | Licence |
|---|---|---|---|
| Linux pkeys API docs | [2] | expected MPK semantics (signals, clone, free) as test oracles | - |
| ERIM (paper) | [4] | reference design for MPK + binary inspection | see paper |
| PKU Pitfalls (paper) | [3] | catalogue of kernel-mediated bypasses to replay | see paper |
| RLBox (paper) | [5] | tainted-type SFI reference; review targets in Firefox-style integrations | see paper |
| LFI | [6] | in-process native-code SFI with a static verifier | MIT (per repo) [6] |
| CHERI (CTSRD) | [1] | capability ISA, Morello-era compartmentalisation research | see site |
| wasm-tools | [11] | generating modules when Wasm is used as SFI | see repo |

## 5. Severity notes (CBSS v0.2)

- Vector: `CBSS:0.2/CAT:intra/ARC:I/CLS:<cls>/CH:<G|O|M>/OL/F/DIR:LAT/...`.
- `OL:A` when the attacker reads/modifies the protected compartment's asset (key, token) without running
  as it; `OL:C` when it runs code or uses authority as that compartment.
- `F:1` normally (one process); `F:2` if the protected compartment serves many clients (a shared library
  holding multiple tenants' keys).
- `CD`: process or VM sandboxes around the whole process do not protect the asset from a peer in the
  same address space, so they do not count. Count only layers between the two compartments.
- `CX`: most intra findings assume the attacker already controls the untrusted compartment (memory bug in
  the library). If that foothold is the threat model's baseline, `AP:B`; otherwise `CX:1`.
- `TM` per R5: pkeys are documented as not primarily a security feature [2]; an MPK system that does not
  claim to stop kernel-mediated access makes those findings `TM:G`, not in-model breaks. Read each
  system's stated threat model before scoring.

## 6. Public case studies

1. PKU Pitfalls (USENIX Security 2020): kernel as confused deputy breaks PKU-based isolation [3].
2. ERIM (USENIX Security 2019): MPK isolation hardened by binary inspection against gadget use [4].
3. RLBox (USENIX Security 2020): retrofitting library sandboxing into Firefox with tainted types [5].
4. LFI (ASPLOS 2024 / repo): verifier-based native-code SFI [6].
5. A Tale of Two Worlds (CCS 2019): enclave SDK edge-call sanitisation bugs [8][12].
6. Binary security of WebAssembly (USENIX Security 2020): in-module exploitation when Wasm is the SFI [10].
7. Owner's thesis: dispersed compartments, P0-P4, MPK vs ARM memory domains (Tarkhani, PhD thesis,
   University of Cambridge).

## 7. Hand-offs

- Enclave/TA boundary, edge calls between host and TEE: **tee-security**.
- Wasm/eBPF/JS runtime as the sandbox: **language-runtime-sandbox-security**.
- Spectre-style leakage across in-process domains (`S1`): **hardware-side-channel-fault**.
- Modelling grants, revocation and P4 "at all times": **formal-modelling-for-boundaries**.
- Gate fuzzing and gadget scanning harnesses: **boundary-fuzzing**; sibling bugs:
  **variant-analysis**; scoring: **severity-triage-cbss**; labelling: **taxonomy-labelling-method**.

## 8. Sources

1. CHERI (University of Cambridge CTSRD): https://www.cl.cam.ac.uk/research/security/ctsrd/cheri/
2. pkeys(7): https://man7.org/linux/man-pages/man7/pkeys.7.html
3. Connor et al., PKU Pitfalls (USENIX Security 2020): https://www.usenix.org/conference/usenixsecurity20/presentation/connor
4. Vahldiek-Oberwagner et al., ERIM (USENIX Security 2019): https://www.usenix.org/conference/usenixsecurity19/presentation/vahldiek-oberwagner
5. Narayan et al., Retrofitting Fine Grain Isolation in the Firefox Renderer (RLBox, USENIX Security 2020): https://www.usenix.org/conference/usenixsecurity20/presentation/narayan
6. LFI project: https://github.com/lfi-project/lfi
7. Tarkhani, Secure Programming with Dispersed Compartments, PhD thesis, University of Cambridge (no URL verified).
8. Van Bulck et al., A Tale of Two Worlds (CCS 2019): https://dl.acm.org/doi/10.1145/3319535.3363206
9. Checkoway and Shacham, Iago attacks: https://hovav.net/ucsd/dist/iago.pdf
10. Lehmann et al., Binary Security of WebAssembly: https://www.usenix.org/system/files/sec20-lehmann.pdf
11. wasm-tools: https://github.com/bytecodealliance/wasm-tools
12. Tale of Two Worlds artefacts: https://github.com/jovanbulck/0xbadc0de
13. WebAssembly security: https://webassembly.org/docs/security/
