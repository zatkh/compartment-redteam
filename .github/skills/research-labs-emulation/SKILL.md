---
name: research-labs-emulation
user-invocable: false
description: >-
  Stand up safe, reproducible research labs for isolation-boundary work and know exactly what each lab can
  and cannot reproduce: OP-TEE on QEMU (TrustZone secure world), Arm CCA on the FVP (realms, RMM,
  attestation tokens), Keystone (RISC-V enclaves), Firecracker (microVM VMM), canonical/tdx (Intel TDX host
  and TDs), AMDSEV and COCONUT-SVSM (SEV-SNP and paravisor), SGX-Step and the Intel SGX SDK (enclaves),
  and kAFL/Nyx for fuzzing TEE and VM targets. Use it before reproducing a TEE/VM finding, building a fuzzing
  harness host, or judging whether a lab result transfers to production. Do NOT use it to decide what to
  hunt (use tee-security or vm-hypervisor-security), for side-channel/fault methodology (use
  hardware-side-channel-fault), firmware chain analysis (use firmware-boot-attestation-chain) or fuzzing
  strategy itself (use boundary-fuzzing).
---

# Research labs and emulation for isolation boundaries

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `research-labs-emulation.internal.md` from it.

## 1. Scope and mental model

A lab is a **model of the target's security model**. Every lab result carries two labels: what it
reproduces (gate logic, state machines, attestation format, timing, hardware behaviour) and which TEE/VM
facets it fakes (isolation root, memory protection, attestation keys). Map the target first with the
compartment model (category, archetype, form, reach; `compartment_model.yaml`), then pick the lab whose
fidelity covers the classes you are hunting:

- G-, O-, A-, P1-P4 classes (logic at gates, shared memory, deputies, policy) reproduce well in emulation.
- E-classes (interrupts, paging, scheduling) need the real monitor or a faithful emulator of it.
- S-classes (microarchitecture, physical) and real attestation (L1 with genuine keys) need real hardware.

Safety rules for every lab: isolated network; no production keys, tenants or data; change default
credentials (canonical/tdx images ship root password 123456 [1]); debug/test-signed builds only; physical
and fault rigs only on owned hardware; follow coordinated disclosure. QEMU itself does not treat TCG
(non-virtualization) emulation as a security boundary, so an emulated lab is not a containment layer [2].

## 2. Lab catalogue (attack surface each lab exposes)

| Lab | Target form / category | What you get | Prerequisites (from source) | Source |
|---|---|---|---|---|
| OP-TEE on QEMU v7/v8 | tee / secure-world | full OP-TEE + normal-world Linux; separate secure and normal UARTs; GDB for normal-world apps and for TEE core (build with `CFG_CORE_ASLR=n`); xtest | `repo` manifest (`qemu_v8.xml` for Armv8), toolchains | [3][4] |
| Arm CCA on FVP (learning path) | tee / confidential-vm (realm) | reference CCA stack on Armv-A AEM Base FVP with RME, realm guest via Docker image, app in realm, CCA attestation token, MEC | AArch64 or x86_64 Linux/macOS host | [5][6][7] |
| Keystone | tee / enclave | security monitor, Eyrie runtime, SDK on QEMU or HiFive Unleashed | RV64 Sv39 (or RV32 Sv32), M/S/U modes, >4 PMP; no RoT, archived project | [8][9] |
| Firecracker | vm / microVM VMM | minimal KVM VMM, API socket, jailer (cgroup/namespace barrier, privilege drop), seccomp filters | Linux host with KVM; production host setup doc for real isolation | [10][11] |
| canonical/tdx | tee / confidential-vm | TDX host and TD images on Ubuntu, QEMU/libvirt launch, TD quote via configfs-tsm, event log/RTMR tools, optional H100 pass-through | 4th/5th Gen Xeon (select SKUs), Xeon 6; BIOS TME/TME-MT/TDX/SEAM loader/SGX; production hardware + PCCS for attestation | [1] |
| AMDSEV | tee / confidential-vm | host/guest kernel, QEMU, OVMF builds and `launch-qemu.sh -sev-snp`; dev features (Ciphertext Hiding, PCI pass-through) | EPYC Zen 3+, BIOS SMEE/SEV/SNP/RMP settings, SEV firmware minimums | [12] |
| COCONUT-SVSM | tee / paravisor | SVSM at a privileged VMPL providing services/device emulation; fuzz targets; Verus proofs | SEV-SNP with VMPL support | [13] |
| Intel SGX SDK (formerly in `intel/linux-sgx`; split out as `confidential-computing.sgx.sdk` from release 2.30) | tee / enclave | SDK, edger8r, signing tools, urts, samples in simulation and hardware mode; reproducible builds | in-kernel SGX driver since Linux 5.11; Flexible Launch Control for hardware mode | [14] |
| SGX-Step | tee / enclave (attack framework) | adversarial kernel driver + user library: page-table and APIC-timer control from user space; single-stepping | SGX-capable Intel CPU; debug enclaves to read RIP via EDBGRD | [15] |
| Open Enclave SDK | tee / enclave | cross-TEE enclave SDK (EDL edge routines) | see repo | [16] |
| kAFL/Nyx | vm, tee guests | VM-snapshot fuzzing with Intel PT coverage; Redqueen/Grimoire; targets incl. SGX enclaves, TDX TDVF, Linux CC hardening | Intel Skylake+ (PT), patched host kernel, ~2 GB RAM per CPU | [17][18] |
| Intel TDX guest hardening setup | tee / confidential-vm guest | documented TDX emulation setup for fuzzing kernel boot and runtime | per docs | [19] |
| TEEzz | tee / secure-world | TA fuzzing on COTS Android devices | rooted test device | [20][21] |
| PartEmu (paper) | tee / secure-world | QEMU+PANDA emulation of QSEE, Kinibi, TEEGRIS, OP-TEE with AFL | tool availability `[unverified]` | [22] |
| SyzTrust | tee / secure-world (Cortex-M) | hardware-assisted state-aware fuzzing of Trusted OSes on MCUs | Cortex-M23/33 boards, debug probe | [23] |

### Fidelity table: what each lab can and cannot reproduce

Y = reproduces faithfully, P = partially, N = no. Base each "N" on the lab's own description; where the
source is silent the cell says `[unverified]`.

| Lab | Gate/TA/SM logic (G, O, A) | Monitor state machine (P5) | Interrupt/paging control (E) | Side channels, faults (S) | Genuine attestation (L1) | Vendor TEE OS / firmware |
|---|---|---|---|---|---|---|
| OP-TEE on QEMU | Y for OP-TEE and its TAs [3] | P: TF-A/OP-TEE as built, emulated CPU | P: emulated, not real timing [2] | N | N (OP-TEE has no architectural attestation; YAML) | N: not QSEE/Kinibi/TEEGRIS (use PartEmu-style emulation [22]) |
| CCA FVP | Y for RSI/RMI and realm guest | Y for the reference RMM/TF-A in the image [5][7] | P (FVP model) | N | P: real token format, model keys `[unverified]` | reference stack only |
| Keystone (QEMU) | Y for SM/Eyrie/SDK | Y for SM | P | N | P: no hardware RoT, so keys are not hardware-bound [8] | n/a |
| Firecracker | Y for VMM/device model (non-TEE) | n/a | Y (real KVM) | Y on real host | n/a | n/a |
| canonical/tdx | Y | Y (real TDX module) | Y | Y (real CPU) | Y on production hardware with PCCS registration [1] | real TDX module and BIOS |
| AMDSEV | Y | Y (real ASP firmware) | Y | Y | Y with real VCEK chain `[unverified detail]` | real SEV firmware |
| COCONUT-SVSM | Y for SVSM | Y for SVSM, real SNP underneath | Y | Y | P (depends on SNP host) | n/a |
| SGX SDK simulation mode | P: EDL/edge logic only | N | N | N | N | N |
| SGX SDK hardware + SGX-Step | Y | Y (real CPU/microcode) | Y (SGX-Step) [15] | Y (lab's own CPU) | Y if platform registered `[unverified]` | real |
| kAFL with TDX emulation | Y for guest input handling [19] | N (emulated TDX) | P | N | N | N |
| TEEzz on device | Y for vendor TAs [20] | P (real TEE OS, black box) | N | N | N | Y (real vendor TEE) |

Rule: a result from a P/N column is a **hypothesis** for production; re-run on real hardware before
claiming TM=I and before scoring F4.

## 3. Hunt checklist (lab workflow)

1. **Pick by class.** List the classes you are hunting (from tee-security / vm-hypervisor-security) and
   choose the lowest-cost lab whose fidelity column is Y for them (fidelity table, section 2).
2. **Pin versions.** Record CPU model, microcode, BIOS, TDX module / SEV firmware / TF-A / OP-TEE / RMM
   versions; the canonical/tdx README shows how to read the TDX module version from `dmesg` [1]; AMDSEV
   lists firmware and kernel minimums [12]. Findings without versions cannot be triaged.
3. **Verify the TEE is really on.** TDX: `dmesg | grep -i tdx` on host and in the TD and the TSM report
   provider [1]; SNP: `dmesg` shows SEV-SNP and RMP, `sev_snp` kvm_amd parameter, guest reports SNP [12].
4. **Debug knobs are lab-only.** OP-TEE TEE-core GDB needs ASLR off [3]; SGX-Step reads RIP from debug
   enclaves [15]; VBS enclaves must not ship debuggable [24]. Record that the reproduction used them.
5. **Harness the untrusted side.** For TEEs the attacker is the host: patch the host driver/VMM (SGX-Step
   patches the untrusted runtime [15]; 0xbadc0de patches untrusted runtimes [25]) rather than the TEE.
6. **Fuzz with snapshots.** kAFL/Nyx for guest kernels and firmware (Intel PT needed) [17]; TEEzz for TAs
   [21]; SyzTrust for Cortex-M Trusted OSes [23].
7. **Attestation tests.** Use real hardware for any quote/report claim; for TDX this needs SGX DCAP, PCCS
   and platform registration [1]; for CCA, the FVP gives a token to study format and verifier logic [5].
8. **Physical rigs.** Interposers and glitchers only on owned boards, isolated from production networks;
   route method questions to hardware-side-channel-fault.
9. **Tear down.** Wipe images and keys, revoke test-signing certificates, record exact configs for the
   report.

## 4. Tools and harnesses (licences from sources)

| Tool | Licence |
|---|---|
| Firecracker [10] | Apache-2.0 |
| canonical/tdx [1] | GPL-3.0 and Apache-2.0 files |
| AMDSEV [12] | MIT |
| COCONUT-SVSM [13] | MIT |
| Keystone [8] | BSD-3 |
| SGX-Step [15] | GPLv3 |
| kAFL [17] | MIT |
| Intel SGX SDK [14], Open Enclave [16], OP-TEE [4], TEEzz [21] | see repos |

## 5. Severity notes (CBSS v0.2)

- A bug reproduced only in a lab with debug features or simulation mode: keep the vector but note it in
  the report; it may be TM=E for production (e.g., debuggable enclaves are never production) [24].
- AP=X if the reproduction required lab-only privileges the real attacker would not have (e.g., physical
  access where the model excludes it).
- Do not score F4 (relying parties) from a lab that has no genuine attestation keys (fidelity table).
- QEMU TCG emulation bugs found while building a lab are not QEMU security bugs per QEMU policy [2].

## 6. Public case studies (labs that found real bugs)

1. PartEmu - emulated four TrustZone OSes; previously unknown bugs in 48 of 194 TAs [22].
2. TEEzz - fuzzing TAs on COTS Android devices [20].
3. SyzTrust - 70 unknown vulnerabilities in IoT Trusted OSes, 10 CVEs [23].
4. kAFL - main fuzzer for Linux confidential-computing guest hardening; targets incl. SGX and TDVF [17].
5. LogoFAIL - emulation harness integrated with LibAFL fuzzed UEFI image parsers [26].
6. Google TDX review - source review of TDX module and SEAM loaders without test hardware; issues fixed before release [27].
7. SGX-Step - enabled single-stepping attack research by many groups [15].
8. GlobalConfusion - mitigation prototyped on OP-TEE [28].

## 7. Hand-offs

- What to hunt in the lab: **tee-security**, **vm-hypervisor-security**,
  **process-container-sandbox-security**.
- Fuzzing strategy and corpus design: **boundary-fuzzing**.
- Side-channel/fault rigs: **hardware-side-channel-fault**; firmware images and boot chain:
  **firmware-boot-attestation-chain**.
- Reporting lab-only results honestly: **redteam-evidence-gate**; disclosure: **disclosure-patch-review**.

## 8. Sources

1. https://github.com/canonical/tdx
2. https://www.qemu.org/docs/master/system/security.html
3. https://optee.readthedocs.io/en/latest/building/devices/qemu.html
4. https://github.com/OP-TEE/optee_os
5. https://learn.arm.com/learning-paths/servers-and-cloud-computing/cca-container/
6. https://developer.arm.com/documentation/den0125/latest
7. https://github.com/TF-RMM/tf-rmm
8. https://github.com/keystone-enclave/keystone
9. https://docs.keystone-enclave.org/en/latest/
10. https://github.com/firecracker-microvm/firecracker
11. https://www.usenix.org/conference/nsdi20/presentation/agache
12. https://github.com/AMDESE/AMDSEV
13. https://github.com/coconut-svsm/svsm
14. https://github.com/intel/confidential-computing.sgx.sdk/
15. https://github.com/jovanbulck/sgx-step
16. https://github.com/openenclave/openenclave
17. https://github.com/IntelLabs/kAFL
18. https://nyx-fuzz.com/
19. https://intel.github.io/ccc-linux-guest-hardening-docs/
20. https://ieeexplore.ieee.org/document/10179302
21. https://github.com/HexHive/teezz-fuzzer
22. https://www.usenix.org/conference/usenixsecurity20/presentation/harrison
23. https://arxiv.org/abs/2309.14742
24. https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves-dev-guide
25. https://github.com/jovanbulck/0xbadc0de
26. https://www.binarly.io/blog/finding-logofail-the-dangers-of-image-parsing-during-system-boot
27. https://services.google.com/fh/files/misc/intel_tdx_-_full_report_041423.pdf
28. https://www.usenix.org/conference/usenixsecurity24/presentation/busch-globalconfusion
