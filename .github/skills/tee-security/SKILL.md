---
name: tee-security
user-invocable: false
description: >-
  Umbrella skill for hunting logical and systematic trust-boundary bugs in trusted execution environments
  (TEEs), treated as ONE category whose implementations differ in form (enclave, secure-world,
  confidential-vm, coprocessor, accelerator) and in security model (isolation root, reach, untrusted set,
  memory protection, attestation). Use it when the target is SGX/Keystone/VBS enclaves, TrustZone TEE OSes
  and trusted apps, VTL1 trustlets, TDX/SEV-SNP/CCA/IBM SE/pKVM/Nitro guests, paravisors/SVSM, Apple SEP or
  GPU confidential computing; when a finding must be labelled with CAT=tee, FORM and RCH; or when you must
  decide whether an attack is inside a TEE's published threat model (rule R5). Do NOT use it for pure
  microarchitectural/physical/fault work (use hardware-side-channel-fault), boot-chain and firmware root of
  trust (use firmware-boot-attestation-chain), lab setup (use research-labs-emulation), or ordinary
  hypervisor/VMM escapes where the guest is not a TEE (use vm-hypervisor-security).
---

# TEE security (all forms, one category)

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `tee-security.internal.md` from it.

Scope: authorised research on systems you own or may test, with coordinated disclosure. No weaponised
exploit code; reproduction stays at "what to check, which harness".

Depth files (same category, split only for length): `references/implementations.md` (facet row per
implementation), `references/enclave.md`, `references/secure-world.md`, `references/confidential-vm.md`,
`references/coprocessor-accelerator.md`, `references/attestation-sealing.md`.

## 1. Scope and mental model

**One category, many implementations.** The compartment model (`compartment_model.yaml`, v0.2) has a single
category `tee`. A TEE gives code and data inside it assurance of integrity and confidentiality against the
software that manages its resources [1][2]. Hardware TEEs differ in goals and ISAs but share building blocks
(verifiable launch, run-time isolation, trusted I/O, secure storage) [3]. The owner's thesis makes the same
point: TEE threat models are specific to each design and can even conflict, so the category is one and the
security model is per implementation [T]. Never split "enclave" and "TEE" into separate categories.

| Form (facet, not category) | Unit protected | Examples (see `references/implementations.md`) |
|---|---|---|
| enclave | region inside an untrusted host process | Intel SGX, RISC-V Keystone, Windows VBS enclaves [35] |
| secure-world | separate world/partition with a TEE OS and trusted apps | TrustZone-A (OP-TEE, Trusty, QSEE, Kinibi), VTL1 Secure Kernel + IUM trustlets |
| confidential-vm | a whole VM or realm | Intel TDX [44], AMD SEV-SNP [45], Arm CCA realms [46], IBM Secure Execution [49], pKVM pVMs [6], AWS Nitro Enclaves [39] |
| coprocessor | separate security processor behind a mailbox | Apple Secure Enclave [40] |
| accelerator | device whose execution/memory is in the TEE | NVIDIA GPU confidential computing [41] |

**Facets you must fill for every target** (YAML `tee.facets`): `isolation_root` (cpu, cpu-module,
security-processor, firmware-monitor, hypervisor), `reach` (host-process, shared-only, normal-world,
mailbox-only), `untrusted` (host-os, hypervisor, host-firmware, dma-devices, physical-memory-bus,
co-resident-uarch, other-tees), `memory_protection` (access-control ... encryption+integrity+freshness),
`attestation` (none-architectural, local, remote).

**Two relations on every TEE.**
1. **Shield (archetype S), direction IN** - the defining relation: the TEE distrusts whoever schedules it,
   pages it, injects its events, serves its calls and supplies its shared memory. Rule R1 therefore allows
   the E-family (E1 scheduling, E2 event injection, E3 paging, E4 environment values) for every TEE form.
   Dominant classes: G1/G2/G4 at the gate, O1/O2/O3 on shared memory, E1-E4, L1/L3 at lifecycle, S1.
2. **Contain, direction OUT/DEP** - every TEE also has an outward edge: the host must be protected from the
   TEE. Its weight is `reach` (YAML `reach_rule`, rule R2):

| reach | What TEE code can touch | Default fan-out if the TEE acts against the host | Canonical case |
|---|---|---|---|
| normal-world | any normal-world physical memory | **F3** whole device | Boomerang: a TA writes kernel memory for an unprivileged app [7] |
| host-process | its host process address space | **F1** one process | SGX enclave malware impersonating its host (SGX-ROP) [8] |
| shared-only | only pages the host shared | F1, deputy usually an **oracle** (A1, OL=A) | CVM used as signing/decryption oracle |
| mailbox-only | a message interface | F1, oracle | coprocessor key-use oracle |

The thesis names both failure directions: semantic-gap confused deputies (Boomerang, HPE) and one-way
trust where a fully trusted enclave can leak via host facilities [T][7][9].

**Rule R5 - threat-model membership is per implementation, never per category.** The TM field of a finding
comes from the specific implementation's published model:
- Intel's own memory-protection table says physical anti-replay is **No** for both Logical- and
  Cryptographic-Integrity modes of TDX and scalable SGX; physical integrity is No (Li) / Partial (Ci) [4].
  Client SGX's MEE had cryptographic freshness; scalable SGX/TDX traded it for size [25].
- The Linux CoCo threat model puts host DoS against CoCo guests **out of scope** but puts side channels,
  malformed and malicious host input (time, entropy, interrupts) **in scope** [5].
- pKVM keeps confidentiality and integrity but by design the host can influence guest **availability** [6].
- The CCC puts basic physical attacks (cold DRAM extraction, bus monitoring) in scope and long-term invasive
  attacks out of scope [1]; Intel and AMD both state DRAM interposer attacks are out of scope for their
  current products [26][27]. Same attack, different TM per implementation.
- NVIDIA GPU CC inherits the CPU TEE's protections and exclusions from the CPU vendor's model [42].

## 2. Attack surface map (cross-form)

| Interface (forms) | Untrusted side | Typical classes | Public example |
|---|---|---|---|
| ECALL/OCALL edge calls generated from EDL; shielding runtime ABI/API (enclave) | host process, OS | G1, G2, G4, O1, O3 | 35 sanitisation bugs in 8 runtimes, ABI and API tiers [12] |
| Syscall/OCALL return values (enclave, library OS, trustlets marshalling to VTL0) | OS | G4 (Iago), E4 | Iago attacks [14]; trustlets marshal syscalls to the VTL0 kernel [38] |
| VBS enclave exports; enclave access to host memory (enclave) | VTL0 host process | G2, O1, A1 | use EnclaveCopyInto/OutOfEnclave for normal memory [37]; restrict API [36] |
| SMC (SMCCC) to TEE OS; GP TEE Client API [34] to TA commands with typed params (secure-world) | normal-world kernel and apps | G1, G3, G5, A1, A4 | GlobalConfusion fail-open param-type check [18]; HPE [9]; SoK of TrustZone TEE bugs [52] |
| TDCALL, TDG.VP.VMCALL (GHCI), #VE; MMIO/PCI config/port I/O (TDX) | host VMM | G1, G4, E2, E4 | Linux CoCo threat matrix [5]; TDX guest hardening [43] |
| VMGEXIT + GHCB, #VC handler (SEV-SNP) | hypervisor | E2, G4, O1 | WeSee injects #VC (vector 29) [11] |
| Non-timer interrupt injection (TDX, SEV-SNP) | hypervisor | E2 | Heckler: auth bypass in OpenSSH and sudo [10] |
| RSI (realm to RMM), RMI (host to RMM) (CCA) | host | G1, G3, P5 | RMM spec [47]; verified RMM design [48] |
| Ultravisor calls (IBM SE); hypercalls + virtio (pKVM); vsock to parent (Nitro) | host / parent | G1, G3, G5, E4 | IBM SE [49]; AVF security [6]; Nitro [39] |
| Shared pages, bounce buffers, nested page tables (all) | host | O1, O2, O3 | SEVered remaps pages via a guest service [23] |
| Page faults, page-table bits, single-stepping (enclave; CVM partly) | OS/hypervisor | E3, E1, S1 | controlled channels [16]; SGX-Step [17]; AsyncShock [15] |
| Ciphertext visibility, DRAM bus, aliasing (CVM, enclave) | hypervisor, physical | S1, L1 | CipherLeaks [24]; BadRAM [25]; Battering RAM [26]; TEE.fail [27] |
| Monitor / loader / security-processor firmware (TDX module, ACMs, ASP, TF-A, RMM) | host, BIOS, SMM | P5 | TDX ACM exit-path interrupt bug [29]; One Glitch on AMD-SP [30]; Plundervolt undervolting SGX [53] |
| Attestation evidence, collateral, verifier policy (all with attestation) | host, network, operator | L1 | forged SGX quotes after Foreshadow [28]; forged TDX quote at UpToDate [27] |
| Sealing, versioning, TA/TEE OS rollback (all) | host storage, loader | L3 | sealing-key extraction [28]; TrustZone downgrade [31][32] |
| Mailbox to security processor (coprocessor) | application-processor kernel | G1, G3 | SEP designed to hold even if the AP kernel is compromised [40] |
| CPU-GPU channel and GPU evidence binding (accelerator) | host, hypervisor | L1, O2 | GPU attestation not bound to the CVM, so it can be relayed [27] |
| TEE to host (reach edge) | the TEE itself | A1, A2, O4 | Boomerang [7]; enclave malware [8] |

## 3. Hunt checklist (organised by facet; the same question applies to every form)

**Gate (declared interface)**
1. Enumerate every entry: ECALL table, TA command IDs, TDCALL/GHCI leafs, GHCB exits, RSI/RMI commands,
   vsock ports, mailbox opcodes. Confirm with the generated stubs/specs; tool: grep the EDL / TA dispatch /
   `#VE`/`#VC` handlers. Untested entries are the first targets (R4: per-application gates carry more bugs).
2. For each pointer/length: is it checked to lie fully outside (in) or inside (out) the TEE, after overflow
   checks, and copied before use? Confirm with a harness that passes overlapping and wrap-around ranges;
   cross-check the 0xbadc0de PoC patterns [12]. Class G1/G2.
3. Typed parameters: does the TA verify `paramTypes` before dereferencing (GP fail-open) [18]? Confirm on
   OP-TEE QEMU with a client passing a value where a memref is expected. Class G1.
4. Reply semantics: every value returned by the host (OCALL result, syscall result, VMCALL output, CPUID,
   MSR, ACPI, time, entropy) is treated as hostile [5][14]. Confirm by fuzzing the host side (kAFL [50]).
   Class G4/E4.
5. Caller identity: can any normal-world process open a session to a privileged TA, or any thread enter any
   enclave entry? Class G5; HPE shows statefulness plus multi-tenancy yields oracles [9].

**Shared memory**
6. Double fetch on shared buffers, bounce buffers, GHCB and virtio rings: check single-copy-then-validate.
   Confirm with a racing host thread or a host that rewrites between reads. Class O1.
7. Ownership/remap: can the host remap, resize or re-permission a shared or private page (SEVered-style)?
   Check RMP/GPT/SEPT state transitions and page acceptance [23]. Class O2.
8. Residue: registers, padding and stack on exit/AEX/world switch; pages returned to the host scrubbed?
   pKVM wipes pages before return [6]. Class O3/L4.

**Environment (R1: always applicable to TEEs)**
9. Interrupts and exceptions: which vectors may the host inject, and do handlers have global effects
   (Heckler, WeSee) [10][11]? Confirm by injecting each allowed vector in a lab VMM. Class E2.
10. Paging and scheduling: secret-dependent page or control flow; thread interleavings induced by faults
    (AsyncShock) [15][16][17]. Class E3/E1.

**Reach (outward edge)**
11. Look up `reach`. For normal-world reach, audit every place the TEE dereferences a normal-world address
    on behalf of a caller: does it check the caller may access that address (Boomerang) [7]? For
    host-process reach, can the enclave touch host memory and is that restricted (VBS strict-memory policy,
    EnclaveRestrictContainingProcessAccess) [36]? Class A1, fan-out by the reach rule.
12. Shared service: one TA/enclave serving many clients - can client B use state created by client A (A4)?

**Isolation root and monitor**
13. Identify the root (YAML `isolation_root`) and its loaders. Review transitions into/out of the monitor
    for implicit trust of host registers (the TDX NP-SEAMLDR ACM exit path restored a host IDT/GDT and
    faulted while still privileged) [29]. Class P5.
14. List privileged configuration the root depends on (MSRs, memory map, SPD, BIOS settings) and who
    validates it; opaque validators reduce assurance [29][25]. Class P4/P5.

**Untrusted set and memory protection (R5)**
15. Copy the vendor's published untrusted set and protection table into the finding before scoring;
    mark the attack I, G or E accordingly [4][5][6]. Hand physical/uarch work to hardware-side-channel-fault.

**Attestation and sealing** (detail: `references/attestation-sealing.md`)
16. Does the relying party check debug flags, TCB status/SVN, measurement of configuration (kernel cmdline,
    initrd, firmware), and bind evidence to a fresh nonce and the channel key [33]? Class L1.
17. Does sealed state resist rollback and does the loader prevent version downgrade of TAs/TEE OS [31]? L3.

### Classify a new TEE implementation in 5 questions

1. **Form** - what is the unit of protection: a region of a host process, a separate world with its own OS,
   a whole VM/realm, a separate processor, or a device?
2. **Isolation root** - who enforces isolation (CPU, signed CPU-mode module, security-processor firmware,
   firmware monitor, hypervisor)? That is where P5 bugs live and what you must trust unaudited.
3. **Reach** - what can TEE code read/write outside itself? This fixes the OUT/DEP fan-out (reach rule).
4. **Untrusted set + memory protection** - from the vendor's own document, list which of host-os,
   hypervisor, host-firmware, dma-devices, physical-memory-bus, co-resident-uarch, other-tees are
   distrusted, and whether memory has access control, encryption, integrity, freshness. This fixes TM (R5).
5. **Attestation** - none/local/remote; what is measured (code, config, firmware SVN, debug state); who
   verifies; is evidence bound to the instance and session? This fixes the L1/L3 surface.

Write the answer as a new row in `references/implementations.md` with a source for every cell, and mark
cells you could not source `[unverified]`.

## 4. Tools and harnesses

| Tool | Good for | Licence (from source) |
|---|---|---|
| OP-TEE on QEMU v7/v8 [51] | secure-world gate, TA and TEE OS logic, GDB on secure world | see repo |
| TEEzz [20][21] | fuzzing TAs on COTS Android devices | see repo |
| PartEmu (paper) [19] | emulating QSEE, Kinibi, TEEGRIS, OP-TEE for AFL fuzzing of TAs | tool availability [unverified] |
| SyzTrust [22] | state-aware fuzzing of Trusted OSes on Cortex-M23/33 | open-sourced per paper |
| SGX-Step [17] | single-stepping and page-table control of enclaves | GPLv3 |
| 0xbadc0de [12] | reference PoCs for enclave interface sanitisation bugs | GPLv3 (attacker code) |
| kAFL/Nyx [50] | fuzzing CVM guest kernels, TDVF, SGX enclaves | MIT |
| Intel TDX guest hardening docs [43] | threat model, device filter, TD guest fuzzing method | docs |
| COCONUT-SVSM [54] | SEV-SNP paravisor at VMPL; has fuzz and verification directories | MIT |
| `ckb.py search/score` (sandbox-vuln-kb) | analogous public records and CBSS vectors | local |

Lab construction and fidelity limits: research-labs-emulation.

## 5. Severity notes (CBSS v0.2)

- Always add `CAT:tee`, `FORM` and `RCH`; ARC is S (old ARC:D maps to S + secure-world + normal-world).
- **TM by R5** from the implementation row, not the category. TM=E gives "Advisory", not a tier.
- **Fan-out**: OUT/DEP follows reach; anything that forges attestation or extracts a platform/attestation
  key is **F4** (relying parties) - Foreshadow quotes [28], TEE.fail PCK [27], One Glitch endorsement keys [30].
- **BR**: I for one TA/enclave, F for an SDK/shielding runtime, P for a TEE OS/guest kernel/paravisor,
  H for hardware, microcode, security-processor firmware or monitor.
- Pitfalls: (a) debug-mode or simulation-mode findings need re-validation on a production configuration;
  (b) do not lower CD because "the hypervisor is trusted" - for a TEE it is the attacker;
  (c) host DoS of a CVM is usually TM=E [5][6].

Worked vectors (computed with `ckb.py score`):

| Finding shape | Vector | Tier |
|---|---|---|
| Boomerang-style TA deputy writes kernel memory | `CBSS:0.2/CAT:tee/ARC:S/CLS:A1/CH:O/OL:C/F:3/DIR:DEP/CD:0/CX:0/AP:B/TM:G/BR:I/PS:T/DT:N/FORM:secure-world/RCH:normal-world` | Critical |
| WeSee/Heckler-style injected exception gives guest-kernel control | `CBSS:0.2/CAT:tee/ARC:S/CLS:E2/CH:E/OL:C/F:1/DIR:IN/CD:0/CX:0/AP:B/TM:I/BR:P/PS:T/DT:N/FORM:confidential-vm/RCH:shared-only` | High |
| HPE-style cross-client oracle in a shared TA | `CBSS:0.2/CAT:tee/ARC:S/CLS:A4/CH:G/OL:A/F:2/DIR:LAT/CD:0/CX:0/AP:B/TM:G/BR:I/PS:T/DT:N/FORM:secure-world/RCH:normal-world` | High |
| Edge-call pointer bug in a shielding runtime | `CBSS:0.2/CAT:tee/ARC:S/CLS:G1/CH:G/OL:C/F:1/DIR:IN/CD:0/CX:0/AP:B/TM:I/BR:F/PS:T/DT:N/FORM:enclave/RCH:host-process` | High |
| DRAM interposer extracts a CVM attestation key (vendor excludes interposers) | `CBSS:0.2/CAT:tee/ARC:S/CLS:S1/CH:S/OL:A/F:4/DIR:IN/CD:0/CX:0/AP:B/TM:E/BR:H/PS:T/DT:N/FORM:confidential-vm/RCH:shared-only` | Advisory |

## 6. Public case studies

1. Boomerang - TEE deputies read/write any normal-world memory; four TEE platforms; Android compromise [7].
2. HPE - 19 vulnerabilities in 95 TAs on three TrustZone OSes; DRM decryption, attestation forgery [9].
3. GlobalConfusion - GP Internal Core API fail-open type check; 14 critical 0-days via GPCheck [18].
4. A Tale of Two Worlds - 35 interface sanitisation bugs in 8 shielding runtimes; 5 CVEs [12][13].
5. Heckler - malicious non-timer interrupts break TDX and SEV-SNP CVMs [10].
6. WeSee - malicious #VC injection leaks kTLS keys and yields a root shell in SEV-SNP [11].
7. SEVered - hypervisor remapping extracts SEV guest memory through a guest service [23].
8. Google/Intel TDX review - 81 attack vectors, 10 confirmed issues; ACM exit-path bug [29].
9. Foreshadow - reads SGX memory, extracts attestation and sealing keys [28].
10. TEE.fail - DDR5 interposer extracts TDX/SNP keys; forged TDX quote; NVIDIA attestation relay [27].
11. Practical enclave malware - SGX-ROP from inside an enclave against its host [8].
12. Downgrade attack on TrustZone - old signed trustlets reloaded after patching [31].

## 7. Hand-offs

- Microarchitectural, physical, fault attacks; per-implementation in/out-of-model table: **hardware-side-channel-fault**.
- Boot chain, monitor/ACM/firmware loaders, measured boot into TEEs: **firmware-boot-attestation-chain**.
- Building OP-TEE/CCA/TDX/SNP/SGX labs and knowing their fidelity: **research-labs-emulation**.
- Gate-by-gate interface audit: **trust-boundary-interface-audit**; fuzz campaigns: **boundary-fuzzing**.
- Host-side VMM bugs that are not TEE-specific: **vm-hypervisor-security**.
- In-enclave/in-TA compartments (MPK, CHERI inside a TEE): **intra-process-compartment-security**.
- Variants across implementations: **variant-analysis** and `sandbox-vuln-kb`; scoring: **severity-triage-cbss**
  and `compartment-attack-surface`; protocols (attestation, RMM state machines): **formal-modelling-for-boundaries**.
- Disclosure to Intel/AMD/Arm/TEE OS vendors: **disclosure-patch-review**.

## 8. Sources

[T] Owner's thesis, Ch. 1 (TEE threat models, Boomerang/HPE, enclave trust), local `thesis.txt` lines 384-440.
1. https://confidentialcomputing.io/wp-content/uploads/sites/10/2023/03/CCC-A-Technical-Analysis-of-Confidential-Computing-v1.3_unlocked.pdf
2. https://confidentialcomputing.io/wp-content/uploads/sites/10/2023/03/Common-Terminology-for-Confidential-Computing.pdf
3. https://arxiv.org/abs/2205.12742
4. https://cdrdv2-public.intel.com/869103/2026%20WW23%20SoC%20Memory%20Protection%20869103-0011.pdf
5. https://docs.kernel.org/security/snp-tdx-threat-model.html
6. https://source.android.com/docs/core/virtualization/security
7. https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/boomerang-exploiting-semantic-gap-trusted-execution-environments/
8. https://arxiv.org/abs/1902.03256
9. https://www.usenix.org/conference/usenixsecurity20/presentation/suciu
10. https://arxiv.org/abs/2404.03387
11. https://arxiv.org/abs/2404.03526
12. https://github.com/jovanbulck/0xbadc0de
13. https://dl.acm.org/doi/10.1145/3319535.3363206
14. https://hovav.net/ucsd/dist/iago.pdf
15. https://www.ibr.cs.tu-bs.de/users/weichbr/papers/esorics2016.pdf
16. https://www.ieee-security.org/TC/SP2015/papers-archived/6949a640.pdf
17. https://github.com/jovanbulck/sgx-step
18. https://www.usenix.org/conference/usenixsecurity24/presentation/busch-globalconfusion
19. https://www.usenix.org/conference/usenixsecurity20/presentation/harrison
20. https://ieeexplore.ieee.org/document/10179302
21. https://github.com/HexHive/teezz-fuzzer
22. https://arxiv.org/abs/2309.14742
23. https://arxiv.org/abs/1805.09604
24. https://www.usenix.org/conference/usenixsecurity21/presentation/li-mengyuan
25. https://badram.eu/
26. https://batteringram.eu/
27. https://tee.fail/
28. https://foreshadowattack.eu/
29. https://services.google.com/fh/files/misc/intel_tdx_-_full_report_041423.pdf
30. https://arxiv.org/abs/2108.04575
31. https://arxiv.org/abs/1707.05082
32. https://googleprojectzero.blogspot.com/2017/07/trust-issues-exploiting-trustzone-tees.html
33. https://www.rfc-editor.org/rfc/rfc9334
34. https://globalplatform.org/specs-library/tee-client-api-specification/
35. https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves
36. https://learn.microsoft.com/en-us/windows/win32/api/winenclaveapi/nf-winenclaveapi-enclaverestrictcontainingprocessaccess
37. https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves-dev-guide
38. https://learn.microsoft.com/en-us/windows/win32/procthread/isolated-user-mode--ium--processes
39. https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave.html
40. https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web
41. https://docs.nvidia.com/confidential-computing/index.html
42. https://docs.nvidia.com/confidential-computing/virtual-machines/threat-model
43. https://intel.github.io/ccc-linux-guest-hardening-docs/
44. https://cc-enabling.trustedservices.intel.com/intel-tdx-enabling-guide/01/introduction/
45. https://www.amd.com/content/dam/amd/en/documents/epyc-business-docs/white-papers/SEV-SNP-strengthening-vm-isolation-with-integrity-protection-and-more.pdf
46. https://developer.arm.com/documentation/den0125/latest
47. https://developer.arm.com/documentation/den0137/latest
48. https://www.usenix.org/conference/osdi22/presentation/li
49. https://www.ibm.com/docs/en/linux-on-systems?topic=kvm-secure-execution
50. https://github.com/IntelLabs/kAFL
51. https://optee.readthedocs.io/en/latest/building/devices/qemu.html
52. https://ieeexplore.ieee.org/document/9152801
53. https://plundervolt.com/
54. https://github.com/coconut-svsm/svsm
