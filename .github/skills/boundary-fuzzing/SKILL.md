---
name: boundary-fuzzing
user-invocable: false
description: >
  Choose, configure and triage fuzzers for compartment boundaries: kernel and driver syscalls including TEE
  drivers (syzkaller/syzlang), hypervisors, VMMs and CVM guest hardening (kAFL, Nyx), generic and custom
  harnesses (LibAFL, AFL++, OSS-Fuzz), JavaScript engines (Fuzzilli), the eBPF verifier (Buzzer), browser IPC
  (MojoLPM) and TrustZone trusted apps and TEE OSes (TEEzz, PARTEMU, SyzTrust). Covers structure-aware
  harnesses, oracles beyond crashes (cross-boundary invariants, differential), and triage into compartment
  classes. Use it after trust-boundary-interface-audit has produced a gate inventory. Do NOT use it to list the
  gates (use trust-boundary-interface-audit), to reason about whole state machines or protocols (use
  formal-modelling-for-boundaries), or to rate a crash (use severity-triage-cbss).
---

# Boundary fuzzing

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `boundary-fuzzing.internal.md` from it.

## 1. Scope and mental model

- **Input.** Rows of the boundary inventory (gate, direction, untrusted writer, trusted consumer). A fuzzer
  plays the *untrusted side* of one gate; the trusted consumer runs instrumented.
- **What fuzzing finds well.** Shape (G1), order and state machine (G3) when the harness can sequence calls,
  replies (G4) when the harness impersonates the untrusted service, double fetch (O1) only with a racing
  writer, residue (O3) only with a poison-and-search oracle, and event injection (E2) only when the harness
  controls interrupts or exceptions. It rarely finds A1-A4 or L1 without a semantic oracle.
- **Direction by archetype.** Contain targets (process, vm, language): fuzz from inside the guest, container
  or module towards the host (OUT). Shield targets (every TEE form): fuzz from the host, hypervisor or normal
  world towards the TEE (IN), and also fuzz the TEE's outward actions when its `reach` is normal-world or
  host-process (DEP). Intra: fuzz both directions of the call gate (LAT).
- **Rule of thumb.** Coverage is necessary, not sufficient: a boundary fuzzer without a boundary oracle finds
  memory-safety crashes in the consumer and misses every silent breach of the promise.

## 2. Where it applies (by compartment category)

| Category | Boundary (DIR) | First-choice fuzzer | Harness shape | Public evidence |
|---|---|---|---|---|
| process | syscalls and ioctls into the host kernel (OUT) | syzkaller with syzlang descriptions [1][2] | declarative syscall descriptions; resources impose call ordering [2] | syzkaller docs tree includes gVisor, Trusty and Hafnium pages [2] |
| process (browser) | renderer -> browser Mojo interfaces (OUT) | MojoLPM [3] | `.mojom` grammar translated to protobuf for libprotobuf-mutator; sequences of method calls [3] | MojoLPM docs name browser-process interfaces exposed to the renderer as most interesting [3] |
| language | JS engine (OUT) | Fuzzilli [4] | IR-level program generation and mutation | see repo [4] |
| language | eBPF verifier (OUT) | Buzzer [5] | generated eBPF programs against the verifier [6] | see repo [5] |
| language | Wasm runtime host functions (OUT) | LibAFL or AFL++ with a module generator (wasm-tools) [7][8][9] | valid-module generator plus host-call sequences | Wasmtime security notes [10] |
| vm | MMIO/PIO/DMA, virtio, hypercalls (OUT) | kAFL/Nyx snapshot fuzzing [11][12] | guest agent drives device accesses; snapshot reset per input | kAFL lists hypervisors among Nyx targets [11] |
| tee (confidential-vm) | host -> CVM guest kernel (IN) | kAFL [11] | fuzz every TDVMCALL/#VE/MMIO/virtio input the guest consumes | kAFL drives the Linux CC hardening effort; Intel guide has boot and runtime fuzzing sections [11][13] |
| tee (enclave) | host -> SGX enclave (IN) | kAFL/Nyx or SDK-level harnesses [11] | ECALL arguments plus adversarial OCALL replies | kAFL lists SGX enclaves and TDX TDVF firmware as targets [11] |
| tee (secure-world) | normal world -> TA / TEE OS (IN) | TEEzz [14][15], PARTEMU [16], SyzTrust [17] | TA command IDs and typed params; TEE OS syscalls | PARTEMU: 194 TAs, bugs in 48 [16]; SyzTrust: 70 bugs, 10 CVEs [17] |
| intra | call gate between compartments (LAT) | LibAFL/AFL++ in-process harness [7][8] | call the gate with adversarial args and callbacks | - |
| any OSS project | per-project harnesses | OSS-Fuzz [18] | libFuzzer-style targets run continuously | see repo [18] |

## 3. Hunt checklist

### 3.1 Choose the fuzzer (decision table)

| If the gate is ... | Use | Why |
|---|---|---|
| a syscall/ioctl surface of a kernel or kernel-like runtime (gVisor, Trusty, Hafnium have docs pages) | syzkaller | resource typing gives realistic call sequences; `enable_syscalls` narrows to the new surface [2] |
| a device model, hypervisor exit handler, firmware or a whole guest kernel | kAFL/Nyx | snapshot reset and Intel PT coverage for full-VM targets; Redqueen and Grimoire help with magic values and syntax [11] |
| a typed IPC interface with an IDL (Mojo) | MojoLPM | generated structure-aware fuzzers reuse unit-test fixtures [3] |
| a compiler, JIT or verifier | Fuzzilli (JS), Buzzer (eBPF) | semantic program generation; differential oracles available |
| a TA or TEE OS you can only reach on a device | TEEzz (COTS Android), SyzTrust (Cortex-M TEEs, hardware-assisted) | on-device execution and state-aware feedback [14][17] |
| a TA or TEE OS whose image you can run in emulation | PARTEMU-style emulation or OP-TEE on QEMU [16][19] | instrumentation that locked-down devices forbid [16] |
| a library-level parser behind a gate | LibAFL or AFL++ (+ OSS-Fuzz if open source) | fastest to stand up; reuse the consumer's parse function |

### 3.2 Build the harness

1. **Play exactly the untrusted side.** The harness may control only what the gate's untrusted writer
   controls (inventory column). A harness that also mutates trusted state produces false positives; MojoLPM
   documents this trap: crashes on the fuzzer thread (which represents the unprivileged renderer) are false
   positives [3].
2. **Structure-aware input.** Describe the interface, not bytes: syzlang for syscalls (keep to official flag
   values and let the fuzzer find unexpected ones, as the syzlang guidance recommends) [2]; protobuf actions
   for IPC [3]; command ID plus typed parameter layout for TA commands (GlobalPlatform TEE Client API [20]);
   descriptor chains for virtqueues; hypercall leaf plus register file for GHCB/GHCI [21][22].
3. **Sequence, not single calls.** Model create -> use -> destroy and re-entry; include actions that let
   other threads run (MojoLPM's RunThread action) so ordering and lifetime bugs (G3) surface [3].
4. **Adversarial replies (G4).** For TEE and shielded-runtime targets, add a mode where the harness answers
   OCALLs, RPCs, `tee-supplicant` requests or device reads with mutated values (Iago-style replies [23]).
5. **Racing writer (O1).** For shared memory, run a second thread or vCPU that flips mutated fields during the
   call; pair with KCSAN in Linux targets [24].
6. **Event injection (E2).** For CVMs and enclaves, add mutations that inject interrupts or exceptions at
   chosen points; the Heckler and WeSee results show this surface is real on SEV-SNP and TDX [25][26].
7. **Snapshot for stateful targets.** Use kAFL/Nyx snapshots when device or guest state makes each input
   expensive to reach [11]; reset per input to keep results reproducible.
8. **Seeds.** Start from recorded legitimate traffic (strace/syz-trace, captured virtio rings, unit tests);
   MojoLPM converts text-proto seeds at build time [3].
9. **Coverage check.** After the first hours, read the coverage report; if the consumer's validation code
   is not covered, the harness is wrong (syzkaller and MojoLPM docs both use coverage for this) [2][3].

### 3.3 Oracles beyond crashes

10. **Sanitisers.** ASan/MSan/UBSan for user space (Chromium ASan guide [27]); KASAN/KMSAN/KCSAN for
    kernels [24]. Use MSan/KMSAN or a poison-and-search check for residue (O3).
11. **Cross-boundary invariants** (write each as an assert in the harness or monitor):
    - the untrusted side never observes bytes from protected memory (poison protected pages; search all
      outputs and shared pages for the poison; Bochspwn Reloaded's taint approach [28]);
    - the trusted side never writes outside memory the caller owns (shadow map of caller-owned ranges);
    - every reply consumed is within the bounds the trusted side requested (G4);
    - a TA or enclave never touches a normal-world/host address the caller did not pass (A1, Boomerang
      class [29]);
    - after teardown or reassignment, no mapping, handle or TLB entry from the old owner survives (L4);
    - resource budget per input is bounded (S3), measured, not inferred from timeouts.
12. **Differential oracles.**
    - Same gate, two implementations (two VMMs serving the same virtio device, two TEE OSes for the same GP
      command): divergent accept/reject decisions are findings.
    - Same input, two execution tiers: Chromium rates V8 tier disagreements as Medium security bugs [30].
    - Same syscall, two runs with different poison: output differences reveal uninitialised data
      (differential syscall fuzzing in Bochspwn Reloaded [28]).
13. **Proof-backed invariants.** Where a fuzzed component is Rust, convert the strongest invariant into a Kani
    harness so it holds for all inputs up to a bound; Firecracker runs 27 Kani harnesses in CI [31]
    (hand off to formal-modelling-for-boundaries).

### 3.4 Triage

14. **Deduplicate** by top-N stack frames plus invariant id, not by crash address.
15. **Discard harness artefacts.** Fuzzer-thread crashes and serialisation DCHECKs in MojoLPM [3]; crashes the
    real untrusted side cannot cause (the harness did more than the inventory allows).
16. **Reachability.** Replay on a real target through the real gate with only the baseline attacker's
    position (CBSS `AP`); note every extra precondition.
17. **Not every crash is a vulnerability.** Chromium treats most crashes as non-security, deliberate
    controlled crashes (e.g. on memory exhaustion) included, and treats MiraclePtr-protected UAFs as
    functional bugs [30].
18. **Label** with the compartment class of the *mechanism* (not the outcome): `ckb.py classify --family <f>
    --title ... --impact ...` gives a silver label to review; `ckb.py search "<crash summary>" --type record`
    returns analogous public bugs.
19. **Minimise and write the reproducer** at the level of "which gate, which call sequence, which field";
    no weaponised exploit code (brief rule 6).

## 4. Tools and harnesses

| Tool | Link | Good for | Licence (if stated) |
|---|---|---|---|
| syzkaller / syzlang | [1][2] | kernel syscall and ioctl surfaces; per-OS support incl. gVisor, Trusty, Hafnium docs | see repo |
| kAFL / Nyx | [11][12] | full-VM targets: firmware, kernels, hypervisors, SGX enclaves, CVM guest hardening | MIT (kAFL) [11] |
| LibAFL | [7] | building custom fuzzers (in-process, snapshot, structure-aware) | see repo |
| AFL++ | [8] | general coverage-guided fuzzing of user-space consumers | see repo |
| OSS-Fuzz | [18] | continuous fuzzing of open-source consumers | see repo |
| Fuzzilli | [4] | JavaScript engine (JIT) fuzzing | see repo |
| Buzzer | [5] | eBPF verifier fuzzing | see repo |
| MojoLPM | [3] | structure-aware Mojo IPC fuzzers from `.mojom` | BSD (Chromium) |
| TEEzz | [14][15] | fuzzing trusted apps on COTS Android devices | see repo |
| PARTEMU | [16] | emulating QSEE, Kinibi, TEEGRIS and OP-TEE plus TAs for AFL-based fuzzing | paper |
| SyzTrust | [17] | state-aware fuzzing of IoT trusted OSes on Cortex-M23/33 | open-sourced per paper |
| OP-TEE on QEMU | [19] | reproducible secure-world target for TA and TEE OS harnesses | see docs |
| wasm-tools | [9] | Wasm module tooling for generating and validating test modules | see repo |
| KCSAN | [24] | data-race oracle for racing-writer harnesses | kernel |
| sgx-step | [32] | single-stepping and interrupt control for enclave event-injection experiments | see repo |

## 5. Severity notes

- A fuzzer crash is evidence of reachability, not of outcome. Set CBSS `OL` from what you demonstrate; if the
  vendor later says an outcome "cannot be ruled out", record `ol_basis: vendor-not-excluded` (labelling guide)
  rather than upgrading silently.
- `AP` comes from the harness: if the harness needed a position the baseline attacker lacks (privileged host
  user, compromised device model), set `AP:X`.
- TEE harnesses that need a malicious host are baseline for Shield targets (`AP:B`), but check the specific
  implementation's model before scoring host DoS or physical effects; the Linux CoCo threat model puts host
  DoS out of scope [33], so such findings become Advisory (`TM:E`, rule R5).
- In browser targets, a crash reachable only from a compromised renderer is still a valid sandbox finding;
  report it with Chromium's severity guideline next to the CBSS vector [30].

## 6. Public case studies

1. PARTEMU: emulation of four TZOSes; AFL found previously unknown bugs in 48 of 194 TAs [16].
2. SyzTrust: state-aware fuzzing of trusted OSes from three vendors; 70 previously unknown bugs, 10 CVEs [17].
3. TEEzz: fuzzing TAs on commercial Android devices [14].
4. kAFL/Nyx: SGX enclaves, TDX TDVF firmware, hypervisors and the Linux CC hardening effort as targets [11].
5. Intel TDX guest hardening: boot-time and runtime fuzzing of the TD guest's host-facing interfaces [13].
6. MojoLPM: generated fuzzers for browser-process Mojo interfaces reachable from the renderer [3].
7. Kani in Firecracker: proof harnesses complement fuzzing for guest-facing virtio and the rate limiter [31].
8. Bochspwn Reloaded: taint and differential techniques for kernel memory disclosure [28].
9. Wang et al.: static double-fetch detection complements dynamic fuzzing for driver code [34].

## 7. Hand-offs

- Need the gate list or a missing row -> **trust-boundary-interface-audit**.
- Crash in a state machine you cannot explain, or an invariant you want for all inputs ->
  **formal-modelling-for-boundaries**.
- Need an emulator, FVP, QEMU+OP-TEE or nested-virt lab -> **research-labs-emulation**.
- Confirmed crash -> **severity-triage-cbss** -> **variant-analysis** -> **disclosure-patch-review**.
- Domain depth: **tee-security**, **vm-hypervisor-security**, **browser-sandbox-security**,
  **language-runtime-sandbox-security**, **process-container-sandbox-security**.
- KB tools and silver labels -> **sandbox-vuln-kb** (`kbq.py tools --interface <i> --pluggable`),
  **compartment-attack-surface**; evidence packaging -> **redteam-evidence-gate**.

## 8. Sources

1. syzkaller: https://github.com/google/syzkaller
2. syzkaller syscall descriptions (syzlang): https://github.com/google/syzkaller/blob/master/docs/syscall_descriptions.md
3. MojoLPM guide: https://chromium.googlesource.com/chromium/src/+/master/mojo/docs/mojolpm.md
4. Fuzzilli: https://github.com/googleprojectzero/fuzzilli
5. Buzzer: https://github.com/google/buzzer
6. Linux eBPF verifier: https://docs.kernel.org/bpf/verifier.html
7. LibAFL: https://github.com/AFLplusplus/LibAFL
8. AFL++: https://github.com/AFLplusplus/AFLplusplus
9. wasm-tools: https://github.com/bytecodealliance/wasm-tools
10. Wasmtime security: https://docs.wasmtime.dev/security.html
11. kAFL: https://github.com/IntelLabs/kAFL
12. Nyx: https://nyx-fuzz.com/
13. Intel TDX guest kernel hardening documentation: https://intel.github.io/ccc-linux-guest-hardening-docs/
14. TEEzz (IEEE S&P 2023): https://ieeexplore.ieee.org/document/10179302
15. TEEzz fuzzer repository: https://github.com/HexHive/teezz-fuzzer
16. PARTEMU (USENIX Security 2020): https://www.usenix.org/conference/usenixsecurity20/presentation/harrison
17. SyzTrust (IEEE S&P 2024): https://arxiv.org/abs/2309.14742
18. OSS-Fuzz: https://github.com/google/oss-fuzz
19. OP-TEE on QEMU: https://optee.readthedocs.io/en/latest/building/devices/qemu.html
20. GlobalPlatform TEE Client API: https://globalplatform.org/specs-library/tee-client-api-specification/
21. AMD GHCB standardization (56421): https://github.com/AMDESE/AMDSEV/blob/main/docs/56421-Guest_Hypervisor_Communication_Block_Standardization.pdf
22. Intel TDX GHCI 1.0: https://cdrdv2-public.intel.com/726790/TDX%20Guest-Hypervisor%20Communication%20Interface_1.0_344426_004.pdf
23. Iago attacks: https://hovav.net/ucsd/dist/iago.pdf
24. KCSAN: https://docs.kernel.org/dev-tools/kcsan.html
25. Heckler: https://arxiv.org/abs/2404.03387
26. WeSee: https://arxiv.org/abs/2404.03526
27. Chromium AddressSanitizer guide: https://chromium.googlesource.com/chromium/src/+/main/docs/asan.md
28. Bochspwn Reloaded: https://j00ru.vexillium.org/papers/2018/bochspwn_reloaded.pdf
29. Boomerang (NDSS 2017): https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/boomerang-exploiting-semantic-gap-trusted-execution-environments/
30. Chromium severity guidelines: https://chromium.googlesource.com/chromium/src/+/main/docs/security/severity-guidelines.md
31. Kani in Firecracker: https://model-checking.github.io/kani-verifier-blog/2023/08/31/using-kani-to-validate-security-boundaries-in-aws-firecracker.html
32. SGX-Step: https://github.com/jovanbulck/sgx-step
33. Linux CoCo (SNP/TDX) threat model: https://docs.kernel.org/security/snp-tdx-threat-model.html
34. Wang et al., double fetches (USENIX Security 2017): https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/wang-pengfei
