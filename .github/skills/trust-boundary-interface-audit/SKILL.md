---
name: trust-boundary-interface-audit
user-invocable: false
description: >
  Systematic host-input enumeration for any compartment (process/container sandbox, VM/microVM/unikernel,
  TEE in any form, language runtime, in-process compartment, AI-agent sandbox). Lists every gate where data,
  control or authority crosses the boundary (calls, returns, shared memory, events/interrupts, files and
  handles, configuration, lifecycle), then asks the shape / provenance / order / reply / identity / authority /
  declassification questions from the compartment model for each gate, and records the result in a boundary
  inventory table. Use it first on any new target, before fuzzing or modelling, and whenever a design or
  interface changes. Do NOT use it to choose or tune a fuzzer (use boundary-fuzzing), to write a formal model
  (use formal-modelling-for-boundaries), to expand one confirmed bug into variants (use variant-analysis) or to
  score a finding (use severity-triage-cbss).
---

# Trust-boundary interface audit

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `trust-boundary-interface-audit.internal.md` from it.

## 1. Scope and mental model

- **Where it sits.** This is the entry method for every category in
  `sandbox-vuln-kb/compartment/taxonomy/compartment_model.yaml` (v0.2): `process`, `vm`, `tee`, `language`,
  `intra`. It produces the boundary inventory that every other method skill consumes.
- **Mental model.** A trusted component consumes input from a less-trusted side and silently assumes
  something about its shape, order, timing or provenance (the KB's core pattern; extensions: identity,
  completeness, uniqueness). The audit makes every such assumption explicit, one gate at a time.
- **Archetype decides the direction you audit.**
  - Contain (C: process, vm, language): the contained side attacks the host or monitor, so audit inputs
    flowing **OUT**. Gate (G) and shared-object (O) classes dominate, plus A1 when a privileged helper acts
    on attacker input.
  - Shield (S: every TEE form): the resource manager attacks the protected compartment, so audit inputs
    flowing **IN**. The E-family (E1-E4) is reachable only here, or behind a malicious backend or driver
    domain (rule R1). Also audit **OUT/DEP** by `reach`: normal-world reach makes the TEE a deputy with whole
    device authority (rule R2; Boomerang [8]).
  - Intra (I): peers share one address space, so audit **LAT** flows in both directions (mutual distrust).
- **Question to class map** (classes from the YAML; ask every question at every gate):

| Question | What the trusted side might assume | Classes | Typical CWE (CWE-1000 view [13]) |
|---|---|---|---|
| Shape | lengths, ranges, counts, flags, ABI register/flag state are sane | G1 | CWE-20 [14], CWE-822 [15] |
| Provenance | a pointer, handle, fd or path refers to something the sender owns | G2, O4, E3, E4 | CWE-822 [15] |
| Order | messages arrive in a legal sequence; no re-entry or replay | G3, E1 | CWE-367 [16] |
| Reply | a value returned by the untrusted side (OCALL, syscall, device, service) is honest | G4 (Iago) | CWE-20 [14] |
| Identity | the caller is who the gate expects; the gate is entered only at declared points | G5, A4 | CWE-441 [17] |
| Authority | the trusted side should exercise its own authority for this caller | A1, A2, A3 | CWE-441 [17] |
| Declassification | only intended bytes leave (no padding, residue, registers, timing) | O3, S1, S2, L4 | CWE-226 [18], CWE-1303 [19], CWE-1342 [20] |
| Time | the value checked is the value used (single fetch from shared memory) | O1 | CWE-367 [16] |
| Ownership | the shared object cannot be remapped, resized or re-permissioned mid-use | O2 | CWE-1189 [21] (SoC variant) |

## 2. Where it applies (by compartment category)

| Category (ARC, DIR) | Untrusted side | Gates to enumerate | Classes that dominate | Public example |
|---|---|---|---|---|
| process (C, OUT/DEP) | container process, renderer, agent tool call | syscalls and ioctls, /proc and fds, runtime hooks, IPC (e.g. Mojo), mounts, config files | G1, G2, A1, O1, P1, P4 | runc fd mishandling via /proc/self/exe [22]; Leaky Vessels [23]; Mojo review rules [24] |
| vm (C, OUT) | guest kernel and user | MMIO/PIO/DMA, virtio rings, hypercalls, emulated instructions, VMM API socket, snapshot files | G1, G3, G4, O1, L2, L4 | VENOM floppy emulation [25]; QEMU security model [26]; Firecracker threat model [27] |
| tee (S, IN; OUT/DEP via reach) | host OS, hypervisor, firmware, devices; normal world | ECALL/OCALL edge, TA commands and shared buffers, SMC, GHCB/GHCI hypercalls, #VC/#VE, MMIO and DMA in a CVM, attestation and sealing | G1, G2, G4, O1, O3, E1-E4, A1, L1 | Tale of Two Worlds [7]; Iago [4]; Boomerang [8]; Heckler [9]; WeSee [10]; Linux CoCo threat model [5] |
| language (C, OUT) | Wasm module, script, eBPF program | host functions and imports, linear-memory bounds, JIT/verifier output, handles into host objects | G1, G2, P1, P5 | Wasmtime security notes [28]; V8 sandbox [29]; eBPF verifier [30] |
| intra (I, LAT) | peer library or compartment | call gates, callbacks, shared buffers, capabilities passed across | G2, G4, O1, O2 | CHERI capability model [31] |
| ai-agent domain (category of its mechanism, usually process) | model output, tool metadata, repository content | tool-call arguments, config files, MCP messages, writable roots | A1, G2, P1, P4 | MCP security best practices [32] |

## 3. Hunt checklist

Work top-down. Every item ends in an entry in the inventory (section 3.4); an empty row is a finding about
coverage, not a pass.

### 3.1 Enumerate gates (inventory first, no bug hunting yet)

1. **Declared calls.** Collect the machine-readable interface where one exists: EDL files (SGX SDK, Open
   Enclave, VBS enclave exports [33]), `.mojom` files [24], syzlang descriptions [34], GlobalPlatform TEE Client
   API commands [35], KVM ioctls [36], the GHCB [37] and GHCI [38] hypercall tables, the CCA RSI/RMI command
   list [39]. Confirm: count entry points in code (grep for the dispatcher) and compare with the spec; every
   undeclared entry is a G5 candidate.
2. **Returns and replies.** For every call the trusted side makes *out* to the untrusted side (OCALL, syscall
   from a shielded runtime, TA RPC to `tee-supplicant`, device register read, agent tool result), record the
   reply fields it consumes. Confirm: list the call sites that read the reply before validating it (G4).
3. **Shared memory.** List every page or buffer both sides can write: virtqueues, GHCB page, TDX shared GPAs,
   TA shared memory, SGX untrusted heap, Wasm linear memory seen by the host, ring buffers. Record who maps,
   who can remap, and the lifetime (O1, O2, L4).
4. **Events and interrupts.** In a TEE: interrupts and exceptions the host can inject (#VC on SEV-SNP [10],
   arbitrary non-timer interrupts on SEV-SNP and TDX [9]), AEX and page faults for enclaves (AsyncShock [11],
   controlled channel [12]). In a Contain boundary: signals, eventfds, completion queues. Record the handler
   that runs and what state it touches (E1, E2, E3).
5. **Environment values.** CPUID, MSRs, ACPI tables, time, entropy, firmware tables, PCI config space; the
   Linux CoCo threat matrix lists malformed and malicious runtime input including time and entropy [5]; the
   Intel TDX guest hardening guide enumerates the TDVMCALL, ACPI, timer and virtio surfaces [6] (E4).
6. **Files, handles, paths.** Every fd, handle, path, mount or socket the trusted side opens on the attacker's
   behalf or receives from it (G2, A1). Confirm by tracing which credentials and which mount namespace the
   open happens in.
7. **Configuration.** Command line, image config, OCI spec, VM config, manifest, policy files, environment
   variables. The CoCo threat model treats host-supplied firmware, kernel and command line as untrusted until
   attested [5] (P2, P4, L1).
8. **Lifecycle.** Create, attest, snapshot/restore, migrate, seal/unseal, hot-plug, teardown, device
   reassignment (L1-L4). Record which state survives each step.

### 3.2 Ask the questions at each gate

For each inventory row, answer every question in the section 1 table with **yes / no / n.a.** and the code
location that justifies it. Then confirm the risky answers:

9. **Shape (G1).** Find where length, count and index fields are bounded; check integer widths at the
   boundary (32-bit guest field into 64-bit host arithmetic), signedness and ABI state (direction flag, FPU
   control words and other register state that the Tale of Two Worlds study audited in shielding runtimes
   [7]). Confirm with a unit harness that passes boundary values, then hand to boundary-fuzzing.
10. **Provenance (G2).** For each pointer or handle: is it checked to lie entirely outside (or inside) the
    protected range *after* arithmetic and *for its full length*? Is the handle owned by the sender? Confirm by
    passing a pointer into the receiver's own memory and a handle/fd the sender should not hold.
11. **Order (G3).** Draw the gate's state machine (init, use, close, error paths, re-entry). Confirm by
    calling out of order, twice, after close and during teardown; if the machine has more than a few states,
    hand to formal-modelling-for-boundaries.
12. **Reply (G4, Iago).** Iago attacks showed a malicious kernel can subvert a protected process through
    syscall return values alone [4]. For each reply: is it range-checked against what was requested (bytes
    returned <= buffer, returned pointer outside the protected region, monotonic time)? Confirm with a stub
    untrusted side that returns adversarial replies.
13. **Identity and entry (G5).** Can the gate be entered by a thread, process, VM or client other than the
    intended one, or at a non-declared offset? Confirm by calling from a second client and, for enclaves and
    trustlets, by attempting entry with unexpected thread or TCS state.
14. **Authority (A1-A4).** Does the trusted side act with its own privilege on an object the caller named?
    For TEEs, decide by `reach`: normal-world reach turns a TA into a whole-device deputy [8];
    host-process reach turns an enclave into a deputy over its host process; shared-only or mailbox-only reach
    usually yields an oracle (YAML `reach_rule`). Confirm by asking the deputy to read or write an object the
    caller cannot access directly (CWE-441 [17]).
15. **Declassification (O3, S2, L4).** Diff every output structure against what the caller is entitled to:
    padding, unions, unused tail, registers on exit, error codes and timing. Bochspwn Reloaded showed how
    padding, partially initialised unions and fixed-size buffers leak uninitialised kernel memory across a
    privilege boundary, and found more than 70 such Windows kernel bugs [1]. Confirm with a fill-pattern
    harness (poison memory, call, search the output for the pattern) (CWE-226 [18]).
16. **Microarchitectural declassification (S1).** Only if the implementation's published model includes the
    substrate; otherwise record it as out of model (R5) and hand to hardware-side-channel-fault (CWE-1303
    [19], CWE-1342 [20]).

### 3.3 Double fetch and TOCTOU (O1): dedicated pass

17. **Definition to apply.** A double fetch reads a value from memory the other side can write more than
    once in one semantic context and assumes it did not change; the original Bochspwn (2013) targeted exactly
    this pattern [1]. Wang et al. found 90 double fetches in Linux (57 in drivers), built a Coccinelle-based
    static checker and reported six new bugs, three of them exploitable [2].
18. **Static search.** Look for two reads of the same shared field (`copy_from_user`, `get_user`, raw
    dereferences of a guest/host shared pointer, reads of a virtqueue descriptor, reads of a GHCB field)
    where the first read gates a check and the second feeds a use. Tools: Coccinelle [40] (the Wang et al.
    pattern), weggli [41] for C/C++ trees you cannot build, CodeQL or Semgrep where a build exists.
19. **Dynamic confirmation.** Run a racing writer thread (or second vCPU, or host thread for a CVM/enclave)
    that flips the field between the two reads. In Linux kernels enable KCSAN, which reports data races and
    can infer racy writes from devices via value changes [3]. A confirmed O1 needs a reproducer that changes
    the outcome, not only a race report.
20. **Fix check.** The correct pattern is copy once into private memory, validate the copy, use only the
    copy; also check that the compiler cannot re-read the shared location (volatile or explicit copy).

### 3.4 Output: boundary inventory table

Write one row per gate to `<target>/boundary_inventory.md` (embargoed targets: private overlay only). The
agent fills every column; unknown is a value, blank is not.

```markdown
| # | Gate | Kind | Direction | Untrusted writer | Trusted consumer (file:function) | Shape | Provenance | Order | Reply | Identity | Authority | Declass. | Single fetch | Candidate classes | Evidence / test | Status |
|---|------|------|-----------|------------------|----------------------------------|-------|------------|-------|-------|----------|-----------|----------|--------------|-------------------|-----------------|--------|
| 1 | GHCB MMIO exit info | shared-mem + hypercall | IN | hypervisor | guest #VC handler (arch/...:fn) | ok | ? | n.a. | no | n.a. | n.a. | ok | no | G4, O1 | harness h-03, race r-01 | hypothesis |
```

- **Kind** in {call, return, shared-mem, event, env-value, handle/path, config, lifecycle}.
- **Direction** in {IN, OUT, LAT, DEP} (YAML `directions`).
- Answers in {ok, no, ?, n.a.}; every `no` or `?` produces a hypothesis row in the hunt log with a test id.
- **Status** in {hypothesis, investigating, confirmed, rejected} (same states as `kbq.py variants --write`).
- Close the audit with a coverage line: gates found vs gates declared; gates with no test; classes the
  archetype allows that no row covers (for a Shield target E1-E4 and L1 even if no public advisory shows them;
  see `ckb.py matrix`).

## 4. Tools and harnesses

| Tool | Link | Good for | Licence (if stated) |
|---|---|---|---|
| Coccinelle | [40] | semantic patches; the Wang et al. double-fetch checker was built on it [2] | see site |
| weggli | [41] | fast AST queries over C/C++ without a build (e.g. two reads of one field) | Apache-2.0 [41] |
| KCSAN | [3] | dynamic data-race detection in Linux, incl. value-change inference | kernel |
| syzlang descriptions | [34] | machine-readable list of kernel syscall/ioctl gates to cross-check the inventory | Apache-2.0 (syzkaller) |
| Mojo security notes | [24] | rules for reviewing browser IPC gates | BSD (Chromium) |
| Intel TDX guest hardening docs | [6] | worked enumeration of a CVM guest's host-facing surface and a device filter | see site |
| `ckb.py search --type class` / `search --cls <code>` | sandbox-vuln-kb | class definitions and labelled public instances per class | KB licence |
| `kbq.py surface <product>` | sandbox-vuln-kb | interfaces a known product exposes, its known bugs, suitable tools | KB licence |

## 5. Severity notes

- An audit produces hypotheses, not severities. Score only confirmed rows with severity-triage-cbss.
- Record the archetype and direction per row now; they fix the CBSS `ARC` and `DIR` fields later and stop a
  common error: labelling host-injected events in a Contain target as E-class (R1 forbids it unless a
  malicious backend or driver domain is in the model).
- For TEE rows record `FORM` and `RCH` from the YAML implementation entry; for DIR=OUT/DEP the default fan-out
  follows reach (normal-world F3, host-process F1, shared-only/mailbox-only F1 and usually an oracle).
- Rows touching the substrate or physical memory: check the implementation's published model before
  investing (R5). The Linux CoCo model, for example, places host denial of service out of scope [5].

## 6. Public case studies

1. Iago attacks: malicious kernel return values subvert a protected process [4].
2. Tale of Two Worlds: ABI and API sanitisation flaws across enclave shielding runtimes [7].
3. Boomerang: TAs with normal-world reach act on untrusted apps' behalf on arbitrary normal-world memory [8].
4. Heckler: hypervisor-injected non-timer interrupts break CVM integrity on SEV-SNP and TDX [9].
5. WeSee: injected #VC exceptions on SEV-SNP leak keys, corrupt kernel data and inject code [10].
6. AsyncShock: exploiting synchronisation bugs in SGX enclaves by controlling scheduling [11].
7. Controlled-channel attacks: page-fault side channel driven by an untrusted OS [12].
8. Wang et al.: static detection of double fetches in Linux, FreeBSD and Android kernels [2].
9. Bochspwn Reloaded: taint tracking finds kernel-to-user uninitialised memory disclosure [1].
10. runc CVE-2019-5736: fd mishandling via /proc/self/exe lets a container overwrite the host runc binary [22].
11. VENOM CVE-2015-3456: guest-reachable floppy controller emulation flaw in QEMU [25].

## 7. Hand-offs

- Gates with structured input and a harnessable consumer -> **boundary-fuzzing** (pass the inventory rows).
- Gates with a non-trivial state machine, protocol or attestation flow -> **formal-modelling-for-boundaries**.
- A confirmed row -> **severity-triage-cbss**, then **variant-analysis**, then **disclosure-patch-review**.
- Category depth: **tee-security**, **vm-hypervisor-security**, **process-container-sandbox-security**,
  **browser-sandbox-security**, **language-runtime-sandbox-security**, **intra-process-compartment-security**,
  **ai-agent-sandbox-security**; substrate rows -> **hardware-side-channel-fault**; boot and measurement rows
  -> **firmware-boot-attestation-chain**.
- Need an emulator or lab setup for a TEE or VMM -> **research-labs-emulation**.
- Labels and corpus lookups -> **sandbox-vuln-kb**, **compartment-attack-surface**; evidence for a finding ->
  **redteam-evidence-gate**.

## 8. Sources

1. Bochspwn Reloaded (Jurczyk, 2018): https://j00ru.vexillium.org/papers/2018/bochspwn_reloaded.pdf
2. Wang et al., double fetches in the Linux kernel (USENIX Security 2017): https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/wang-pengfei
3. Kernel Concurrency Sanitizer (KCSAN): https://docs.kernel.org/dev-tools/kcsan.html
4. Iago attacks (Checkoway and Shacham): https://hovav.net/ucsd/dist/iago.pdf
5. Linux CoCo (SNP/TDX) threat model: https://docs.kernel.org/security/snp-tdx-threat-model.html
6. Intel TDX guest kernel hardening documentation: https://intel.github.io/ccc-linux-guest-hardening-docs/
7. A Tale of Two Worlds (CCS 2019): https://dl.acm.org/doi/10.1145/3319535.3363206
8. Boomerang (NDSS 2017): https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/boomerang-exploiting-semantic-gap-trusted-execution-environments/
9. Heckler: https://arxiv.org/abs/2404.03387
10. WeSee: https://arxiv.org/abs/2404.03526
11. AsyncShock (ESORICS 2016): https://www.ibr.cs.tu-bs.de/users/weichbr/papers/esorics2016.pdf
12. Controlled-channel attacks (S&P 2015): https://www.ieee-security.org/TC/SP2015/papers-archived/6949a640.pdf
13. CWE-1000 research view: https://cwe.mitre.org/data/definitions/1000.html
14. CWE-20 Improper Input Validation: https://cwe.mitre.org/data/definitions/20.html
15. CWE-822 Untrusted Pointer Dereference: https://cwe.mitre.org/data/definitions/822.html
16. CWE-367 TOCTOU Race Condition: https://cwe.mitre.org/data/definitions/367.html
17. CWE-441 Unintended Proxy or Intermediary (Confused Deputy): https://cwe.mitre.org/data/definitions/441.html
18. CWE-226 Sensitive Information in Resource Not Removed Before Reuse: https://cwe.mitre.org/data/definitions/226.html
19. CWE-1303 Non-Transparent Sharing of Microarchitectural Resources: https://cwe.mitre.org/data/definitions/1303.html
20. CWE-1342 Information Exposure through Microarchitectural State after Transient Execution: https://cwe.mitre.org/data/definitions/1342.html
21. CWE-1189 Improper Isolation of Shared Resources on SoC: https://cwe.mitre.org/data/definitions/1189.html
22. NVD CVE-2019-5736 (runc): https://nvd.nist.gov/vuln/detail/CVE-2019-5736
23. runc GHSA-xr7r-f8xq-vfvv (Leaky Vessels): https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv
24. Chromium Mojo security notes: https://chromium.googlesource.com/chromium/src/+/main/docs/security/mojo.md
25. NVD CVE-2015-3456 (VENOM): https://nvd.nist.gov/vuln/detail/CVE-2015-3456
26. QEMU security documentation: https://www.qemu.org/docs/master/system/security.html
27. Firecracker design and threat model: https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md
28. Wasmtime security: https://docs.wasmtime.dev/security.html
29. V8 sandbox: https://v8.dev/blog/sandbox
30. Linux eBPF verifier: https://docs.kernel.org/bpf/verifier.html
31. CHERI: https://www.cl.cam.ac.uk/research/security/ctsrd/cheri/
32. MCP security best practices: https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices
33. VBS enclaves development guide: https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves-dev-guide
34. syzkaller syscall descriptions (syzlang): https://github.com/google/syzkaller/blob/master/docs/syscall_descriptions.md
35. GlobalPlatform TEE Client API: https://globalplatform.org/specs-library/tee-client-api-specification/
36. Linux KVM API: https://docs.kernel.org/virt/kvm/api.html
37. AMD GHCB standardization (56421): https://github.com/AMDESE/AMDSEV/blob/main/docs/56421-Guest_Hypervisor_Communication_Block_Standardization.pdf
38. Intel TDX GHCI 1.0: https://cdrdv2-public.intel.com/726790/TDX%20Guest-Hypervisor%20Communication%20Interface_1.0_344426_004.pdf
39. Arm CCA RMM specification (RSI/RMI): https://developer.arm.com/documentation/den0137/latest
40. Coccinelle: https://coccinelle.gitlabpages.inria.fr/website/
41. weggli: https://github.com/weggli-rs/weggli
