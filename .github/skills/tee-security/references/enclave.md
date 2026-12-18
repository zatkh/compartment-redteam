# Form: enclave (SGX, Keystone, VBS enclaves, Penglai)

An enclave is a protected region inside an untrusted host process (YAML `tee.forms.enclave`). Reach is
`host-process`: the enclave can usually read and write its host, so OUT/DEP findings default to F1 and the
enclave can be malware against its own host [1]. The IN side is dominated by the edge-call gate and by the
OS controlling paging, interrupts and scheduling (R1).

## Implementations

| | Intel SGX | RISC-V Keystone | Windows VBS enclave | Penglai (research) |
|---|---|---|---|---|
| Root | CPU + microcode [2] | M-mode security monitor with PMP [3][4] | Hyper-V / VTL1 [5] | RISC-V monitor, scalable memory protection [6] |
| Untrusted | OS, hypervisor, firmware, memory bus [2][7] | host OS (YAML); no HW memory encryption [4] | host OS (YAML) | per paper [6] |
| Gate | EENTER/EEXIT/AEX; ECALL/OCALL from EDL | SBI calls to SM; edge calls via shared buffer (Eyrie) [4][8] | exported `LPENCLAVE_ROUTINE`s; EDL code generator [5][9] | per paper |
| Host access | enclave can access host memory | host-process (YAML) | yes, unless restricted [10] | per paper |
| Attestation | remote (quotes) [2] | remote; needs platform RoT [4] | remote (YAML) | per paper |

Keystone status: archived and no longer developed (Emeritus, Oct 2026) [4]. Treat it as a research and
teaching target.

## VBS enclave specifics (public Microsoft Learn only)

- A VBS enclave is a software-based TEE inside the host application's address space, isolated in a secure
  partition of memory [5].
- `EnclaveRestrictContainingProcessAccess(TRUE, ...)` makes enclave accesses to the containing process an
  access violation; `EnclaveCopyIntoEnclave`/`EnclaveCopyOutOfEnclave` still work; the same restriction can
  be set statically with `IMAGE_ENCLAVE_POLICY_STRICT_MEMORY` and changed at runtime by the API [10].
  Hunt: an enclave that leaves access unrestricted and dereferences host pointers is a deputy with
  host-process reach (A1); an enclave that restricts but reads host memory twice through the copy APIs is
  still exposed to O1.
- The development guide strongly recommends the copy accessors for all normal-memory reads/writes; only
  functions exported by the primary image are callable from the host; enclave DLLs require `/INTEGRITYCHECK`
  and CFG (`/GUARD:MIXED`); VEIID binds platform-DLL imports to known IDs; signing needs code-signing,
  enclave and author EKUs; `IMAGE_ENCLAVE_POLICY_DEBUGGABLE` plus `ENCLAVE_VBS_FLAG_DEBUG` make an enclave
  debuggable and must never ship [9].
  Hunt: shipped binaries with the debuggable policy bit; family/image ID and SVN reuse across builds (L1/L3).
- Memory-aliasing research against VBS (Download More RAM, CVE-2026-23670, partially mitigated) is listed
  on the BadRAM site [11]; route to hardware-side-channel-fault.

## Known bug families (enclave form)

| Family | Class | What it showed | Source |
|---|---|---|---|
| Shielding-runtime sanitisation (ABI and API tiers) | G1, G2, O3 | 35 vulnerabilities in 8 open-source runtimes for SGX, RISC-V and Sancus (PoCs cover the Intel SGX SDK, Open Enclave, Graphene, SGX-LKL, Keystone, Sancus; patches also landed in Asylo and the Rust compiler); edger8r, deep-copy marshalling and Rust did not fully remove the surface | [12][13] |
| Iago | G4 | a malicious kernel returns crafted syscall results to subvert a protected process | [14] |
| AsyncShock | E1 | OS-controlled thread interruption exploits synchronisation bugs in enclaves | [15] |
| Controlled channel | E3 | page faults from an untrusted OS reveal secret-dependent access patterns | [16] |
| SGX-Step | E2/E3 | APIC timer + page-table control from user space; single-steps enclaves | [17] |
| Foreshadow (L1TF) | S1 | reads enclave memory, extracts attestation and sealing keys | [18] |
| Plundervolt | S1/fault | undervolting via privileged MSR faults enclave computation; CVE-2019-11157 | [19] |
| ÆPIC Leak | S1 | architectural stale-data read via APIC MMIO; relevant to SGX | [20] |
| Downfall | S1 | Gather Data Sampling; SGX also affected | [21] |
| Enclave malware | A1/A2 (OUT) | SGX-ROP from inside an enclave against its host | [1] |
| Survey | - | catalogue of published SGX attacks | [22] |

## Enclave hunt checklist (adds to SKILL.md section 3)

1. **ABI tier on every entry/exit**: are CPU flags and extended state sanitised, the stack switched to an
   enclave stack before use, and registers scrubbed on exit? Confirm by diffing the entry stub against the
   0xbadc0de findings [12]. G1/O3.
2. **API tier per ECALL/OCALL**: pointer-in-enclave vs pointer-outside checks for the whole range,
   `strlen` on untrusted strings, size arithmetic overflow, `[user_check]`-style unchecked pointers,
   double fetch of host buffers. Confirm with an EDL-driven host harness. G1/G2/O1.
3. **OCALL results**: treat every return value and out-buffer as adversarial (Iago) [14]. G4.
4. **Concurrency**: multiple threads/TCS entering the same enclave; re-entrancy during OCALLs; can a fault
   pause one thread at a chosen point (AsyncShock) [15]? E1.
5. **Exception paths**: AEX/SSA handling and in-enclave signal emulation; can the host inject an exception
   that the runtime forwards into enclave code? E2.
6. **Secret-dependent paging/control flow**: profile page accesses with SGX-Step or a controlled-channel
   harness on a debug enclave [16][17]. E3/S1 (TM per R5).
7. **Identity and policy**: debug attribute, signer vs enclave measurement in sealing policy, SVN bumps
   on security fixes [2]. L1/L3.
8. **Outward reach**: does the enclave restrict host access (VBS) or otherwise limit what it touches in
   the host [10]? A1 with F1 per reach rule.

## Sources

1. https://arxiv.org/abs/1902.03256
2. https://eprint.iacr.org/2016/086
3. https://arxiv.org/abs/1907.10119
4. https://github.com/keystone-enclave/keystone
5. https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves
6. https://www.usenix.org/conference/osdi21/presentation/feng
7. https://foreshadowattack.eu/
8. https://docs.keystone-enclave.org/en/latest/
9. https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves-dev-guide
10. https://learn.microsoft.com/en-us/windows/win32/api/winenclaveapi/nf-winenclaveapi-enclaverestrictcontainingprocessaccess
11. https://badram.eu/
12. https://github.com/jovanbulck/0xbadc0de
13. https://dl.acm.org/doi/10.1145/3319535.3363206
14. https://hovav.net/ucsd/dist/iago.pdf
15. https://www.ibr.cs.tu-bs.de/users/weichbr/papers/esorics2016.pdf
16. https://www.ieee-security.org/TC/SP2015/papers-archived/6949a640.pdf
17. https://github.com/jovanbulck/sgx-step
18. https://foreshadowattack.eu/
19. https://plundervolt.com/
20. https://aepicleak.com/
21. https://downfall.page/
22. https://arxiv.org/abs/2006.13598
