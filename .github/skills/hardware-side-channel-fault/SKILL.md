---
name: hardware-side-channel-fault
user-invocable: false
description: >-
  Hunt and triage substrate attacks on isolation boundaries: microarchitectural leaks (Meltdown,
  Foreshadow/L1TF, Downfall, ÆPIC Leak, Zenbleed), controlled channels and single-stepping, ciphertext side
  channels, physical memory aliasing and bus interposers (BadRAM, Battering RAM, TEE.fail), DRAM disturbance
  (Rowhammer), and voltage/clock fault injection (Plundervolt, CLKSCREW, One Glitch). Its core output is an
  in-model/out-of-model decision per TEE implementation (rule R5) so a finding gets the right TM before
  CBSS scoring. Use it when the mechanism is shared hardware, physical access or operating-point abuse.
  Do NOT use it for gate/shared-memory/logic bugs in a TEE (use tee-security), boot-chain or firmware root of
  trust (use firmware-boot-attestation-chain), building the hardware lab (use research-labs-emulation), or
  hypervisor logic escapes (use vm-hypervisor-security).
---

# Hardware side channels and fault injection

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `hardware-side-channel-fault.internal.md` from it.

Safety: physical and fault experiments only on hardware you own or are authorised to test; no extraction of
production keys; publish through coordinated disclosure. No weaponised code here.

## 1. Scope and mental model

- **Classes.** S1 microarchitectural leakage (V1), S2 enforcement-created covert/metadata channels, S3
  exhaustion (V5), **S4 substrate fault injection** (V2: voltage/clock glitching, DRAM disturbance, bus
  tampering; added in model v0.2); channel `S` (substrate). Controlled channels and single-stepping are
  environment control (E3 paging, E2 interrupts, rule R1) used to *amplify* S1. For faults, put S4 first and
  the effect second: `S4+P5` when the fault breaks the enforcement TCB (custom firmware on a security
  processor), `S4+I1` when it creates a memory-safety bug inside the compartment. Whether S4 is in model is
  read from the implementation's security model (R5).
- **Categories and direction.** Against TEEs the attacker is the resource manager or a physical insider:
  DIR=IN, archetype S. Against VMs/processes the attacker is a co-tenant: DIR=LAT, archetype C.
- **R5 is the whole game.** The same attack is in-model for one implementation and excluded for another.
  Intel's memory-protection table: physical anti-replay is No for TDX and scalable SGX in both integrity
  modes; physical integrity is No (Li) / Partial (Ci); AES-XTS only protects against adversaries who see a
  ciphertext once [1]. CCC puts cold-DRAM extraction and bus monitoring in scope and invasive chip attacks
  out of scope [2]. Intel and AMD state DRAM interposer attacks are out of scope for current products
  [3][4]. Side channels are inside the Linux CoCo guest threat model [5].

## 2. Attack surface map

| Mechanism | Who is untrusted | Classes | Public example |
|---|---|---|---|
| Transient execution across privilege/VM boundaries | co-resident software | S1 | Meltdown [6]; Foreshadow/L1TF incl. SGX, SMM, cross-VM (CVE-2018-3615/3620/3646) [7]; Downfall/GDS CVE-2022-40982, SGX affected [8] |
| Architectural stale-data bugs | privileged host (vs SGX); co-tenant | S1 | ÆPIC Leak CVE-2022-21233, relevant only to SGX per authors [9]; Zenbleed CVE-2023-20593, Zen 2 YMM register leak [10] |
| Page-fault / page-table side channels | OS, hypervisor | E3 + S1 | controlled-channel attacks [11]; SGX-Step page-table tracking [12] |
| Interrupt-driven single/zero-stepping | OS, hypervisor | E2 + S1 | SGX-Step APIC timer [12]; TDX review discusses single/zero-step mitigations [13] |
| Ciphertext visible to the host | hypervisor | S1 | CipherLeaks on SEV-ES/SNP [14]; Ciphertext Hiding as countermeasure [15][3] |
| Static memory aliasing via SPD | root (unlocked SPD) or physical | S1, L1 | BadRAM CVE-2024-21944: SNP read/write/replay, attestation replay [16] |
| Dynamic aliasing interposer (DDR4) | physical insider | S1, L1 | Battering RAM: scalable SGX plaintext access, SNP attestation break, <$50 [4] |
| Passive bus interposer (DDR5) | physical insider | S1, L1 | TEE.fail: keys from TDX and SNP (with Ciphertext Hiding); PCK extraction; <$1000 [3] |
| DRAM disturbance | co-resident software | S1/V2 | Rowhammer [17]; Intel says Ci mode improves protection [1]; TDX review rated it a significant risk [13] |
| Software-controlled voltage/frequency | privileged host kernel | fault (S4, effect I1/P5) | Plundervolt CVE-2019-11157 on SGX [18]; CLKSCREW on TrustZone [19] |
| Physical voltage glitching of a security processor | physical insider | fault (S4+P5), L1 | One Glitch: custom AMD-SP firmware, endorsement-key extraction, VCEK derivation [20] |

### Per-implementation in-model / out-of-model table (R5)

I = inside the published model (vendor fixed or claims protection), E = explicitly excluded, G = model
silent in the sources here. Every cell carries its source; `[unverified]` means no public statement found.

| Implementation | SW uarch leaks | Controlled channel / stepping | Host-visible ciphertext | Physical passive (bus snoop) | Physical active (replay/alias) | SW-induced fault | Physical fault |
|---|---|---|---|---|---|---|---|
| Intel SGX client (MEE) | I: Foreshadow, ÆPIC, Downfall fixed by microcode [7][9][8] | G [unverified] | G [unverified] | I per authors [18] | I: crypto freshness; BadRAM only partial [16] | I: Plundervolt fixed, state in attestation [18] | G [unverified] |
| Intel SGX scalable (TME-MK) | I (as above) | G [unverified] | G [unverified] | Partial per Intel [1]; interposers E [3] | E: no physical anti-replay [1]; Battering RAM out of scope [4] | Rowhammer: Ci improves [1] | G [unverified] |
| Intel TDX | I: side channels in Linux guest model [5]; analysed in review [13] | I: mitigations reviewed [13] | I: shared-KeyID reads of private lines return a fixed pattern [1] | Partial [1]; interposers E [3] | E: no anti-replay [1]; static aliases blocked by boot-time checks [16] | Rowhammer a significant risk [13]; Ci improves [1] | G [unverified] |
| AMD SEV-SNP | I [5] | G [unverified] | I after Ciphertext Hiding (Zen 5) [3][15]; CipherLeaks before [14] | E: interposers out of scope [3] | Static SPD aliasing I (fixed, CVE) [16]; dynamic E [4] | G [unverified] | One Glitch vendor stance [unverified] [20] |
| Arm CCA | G [unverified] | G [unverified] | G [unverified] | G [unverified] | spec appears to require alias checks; untested [16][4] | G [unverified] | G [unverified] |
| TrustZone-A (vendor TEE OS) | TF-A ships Spectre-class advisories [21] | G [unverified] | n/a | G [unverified] | userspace aliasing shown (DisARMed) [16] | CLKSCREW shown; vendor stance [unverified] [19] | G [unverified] |
| Windows VBS / VTL1 | G [unverified] | G [unverified] | n/a | G [unverified] | software-only aliasing: CVE-2026-23670, partial patch, so I [16] | G [unverified] | G [unverified] |
| Android pKVM | G [unverified] | G [unverified] | n/a | G; supply chain trusted [22] | G [unverified] | G [unverified] | debugger attach: pVM loses prior keys [22] |
| RISC-V Keystone | G [unverified] | G [unverified] | n/a | no HW memory encryption [23] | PMP aliasing bypass shown [16] | G [unverified] | G [unverified] |
| Apple SEP | I: dedicated core vs shared-core channels; DPA/SPA countermeasures [24] | n/a (own processor) | n/a | I: encrypted + authenticated memory [24] | I: anti-replay from A11/S4 [24] | I: power/clock monitors [24] | I: monitors, tamper detection [24] |
| NVIDIA GPU CC | CPU part per CPU vendor [25]; boundaries do not remove side-channel risk [26] | per CPU vendor [25] | per CPU vendor [25] | Hopper PPCIe NVLink unencrypted [25] | per CPU vendor [25] | G [unverified] | G; physical risk not removed [26] |

Host DoS: E for x86 CoCo guests [5] and for pKVM availability [22]. S3 findings against these are Advisory.

## 3. Hunt checklist

1. **Write the R5 row first.** Copy the target's row from the R5 table above (or build one from vendor docs) into the finding;
   decide I/G/E before any scoring. Tool: this table + `tee-security/references/implementations.md`.
2. **Secret-dependent control flow and memory access** in TEE code (crypto, parsers, comparisons).
   CCC: side-channel mitigation is shared between TEE vendors, third parties and app developers [2].
   Confirm with a constant-time review and, on SGX, a single-stepped trace of a debug enclave [12].
3. **Page-granular secret dependence**: map which pages are touched per secret bit; confirm with a
   controlled-channel harness (fault on every page) [11]. E3.
4. **Stepping resistance**: can the host interrupt the TEE at instruction granularity? For TDX check the
   reviewed single/zero-step mitigations are active [13]; for SGX test with SGX-Step [12]. E2.
5. **Ciphertext exposure**: can the hypervisor read guest ciphertext (SEV without Ciphertext Hiding) and
   observe it change for low-entropy values [14][15]? S1.
6. **Deterministic encryption at fixed addresses**: secrets with low entropy at stable physical addresses
   leak to anyone who can observe ciphertext repeatedly; Intel advises adding or varying entropy [1]; this
   is the TEE.fail primitive [3]. Review key-handling code for this pattern.
7. **Memory-configuration trust**: are SPD chips write-locked (BadRAM gives an i2cdetect check for DDR4)
   and is boot-time alias checking present and current (AMD firmware fix; Intel alias-check module) [16]?
8. **DRAM disturbance**: integrity mode (Li vs Ci) and ECC for TDX; whether a bit flip in private memory
   is detected [1][13]. Confirm with Rowhammer test patterns on owned hardware [17].
9. **Operating-point interfaces**: is undervolting/overclocking reachable from the untrusted kernel, and
   is its disabled state reflected in attestation [18][19]? Confirm by reading the attested config.
10. **Security-processor glitch exposure**: security-processor firmware and endorsement-key handling; any
    fault that yields custom firmware is fleet-wide (F4) [20]. Lab only, owned boards.
11. **Mitigation state on hosts and guests**: Linux hw-vuln docs describe each issue's mitigations and
    controls (L1TF, MDS, TAA, MMIO stale data, SRSO, GDS, RFDS, ITS, VMSCAPE ...) [27]; CVM guests also
    follow the transient-execution section of the TDX guest hardening guide [28].
12. **TCB recovery**: after a microcode fix, does attestation expose the new TCB level and do verifiers
    require it? Hand off to firmware-boot-attestation-chain.

## 4. Tools and harnesses

| Tool | Good for | Licence (from source) |
|---|---|---|
| SGX-Step [12] | APIC single-stepping, page-table tracking, Foreshadow/Plundervolt support | GPLv3 |
| BadRAM artefacts [16] | SPD modification scripts, PoCs, open SPD programmer board | see repo |
| Battering RAM artefacts [4] | open schematics/board files for a DDR4 interposer, PoCs | see repo |
| TEE.fail paper [3] | DDR5 interposer construction guidance | paper |
| Downfall PoC [8], ÆPIC Leak PoC [9], Plundervolt repo [18] | reproducing vendor-fixed issues on owned test machines | see repos |
| Linux hw-vuln docs [27] | mitigation status and knobs | docs |
| Vendor guidance [29][30][31][32] | official mitigation and scope statements (input to R5) | - |

## 5. Severity notes (CBSS v0.2)

- TM from the R5 table in section 2. A physical attack that the vendor excludes is Advisory even when it breaks
  attestation; keep it visible because it changes deployment advice (TEE.fail recommends knowing where the
  attested machine is) [3].
- Fan-out: key extraction that forges attestation for a platform or fleet is F4 (Foreshadow quotes [7],
  TEE.fail PCK [3], One Glitch endorsement keys [20], Battering RAM provisioning key [4]).
- AP: for TEEs the root/hypervisor attacker is baseline (B); physical access is baseline only where the
  implementation's model includes physical attackers, otherwise TM=E already applies.
- Pitfalls: (a) reproducing on a debug enclave is fine for research but state it; (b) a side channel in
  the application's own code is BR=I, in the SDK BR=F, in the CPU BR=H; (c) DIR=LAT for co-tenant leaks
  between ordinary VMs/processes.

| Finding shape | Vector | Tier |
|---|---|---|
| Downfall-style leak of one enclave's data (vendor fixed) | `CBSS:0.2/CAT:tee/ARC:S/CLS:S1/CH:S/OL:A/F:1/DIR:IN/CD:0/CX:0/AP:B/TM:I/BR:H/PS:T/DT:N/FORM:enclave/RCH:host-process` | Medium |
| Foreshadow-style attestation key extraction (vendor fixed) | `CBSS:0.2/CAT:tee/ARC:S/CLS:S1/CH:S/OL:A/F:4/DIR:IN/CD:0/CX:0/AP:B/TM:I/BR:H/PS:T/DT:N/FORM:enclave/RCH:host-process` | Critical |
| Interposer key extraction, vendor excludes interposers | `CBSS:0.2/CAT:tee/ARC:S/CLS:S1/CH:S/OL:A/F:4/DIR:IN/CD:0/CX:0/AP:B/TM:E/BR:H/PS:T/DT:N/FORM:enclave/RCH:host-process` | Advisory |
| Plundervolt-style fault creates OOB write in an enclave | `CBSS:0.2/CAT:tee/ARC:S/CLS:S4+I1/CH:S/OL:C/F:1/DIR:IN/CD:0/CX:0/AP:B/TM:I/BR:H/PS:T/DT:N/FORM:enclave/RCH:host-process` | High |
| Glitch yields custom security-processor firmware (vendor stance unknown) | `CBSS:0.2/CAT:tee/ARC:S/CLS:S4+P5/CH:S/OL:C/F:4/DIR:IN/CD:0/CX:0/AP:X/TM:G/BR:H/PS:P/DT:N/FORM:confidential-vm/RCH:shared-only` | High |
| Cross-VM transient leak between ordinary VMs | `CBSS:0.2/CAT:vm/ARC:C/CLS:S1/CH:S/OL:A/F:3/DIR:LAT/CD:0/CX:0/AP:B/TM:I/BR:H/PS:T/DT:N` | High |

## 6. Public case studies

1. Foreshadow - SGX memory, attestation and sealing keys; NG variants hit kernel, SMM and VMs [7].
2. Downfall - Gather Data Sampling across users, VMs and SGX; microcode with up to 50% overhead for some workloads per Intel [8].
3. ÆPIC Leak - architectural leak via APIC MMIO; relevant to SGX [9].
4. Zenbleed - Zen 2 YMM register leak across processes/threads [10].
5. CipherLeaks - ciphertext side channel steals constant-time OpenSSL keys from SEV-ES/SNP [14].
6. BadRAM - $10 SPD tampering breaks SNP and its attestation; fixed by firmware [16].
7. Battering RAM - $50 DDR4 interposer; plaintext access to scalable SGX; SNP attestation break [4].
8. TEE.fail - DDR5 interposer; TDX/SNP key extraction; forged TDX quote; GPU attestation relay [3].
9. Plundervolt - software undervolting faults SGX; CVE-2019-11157 [18].
10. CLKSCREW - DVFS faults extract TrustZone keys and load self-signed code [19].
11. One Glitch - AMD-SP voltage glitching on Zen 1-3; forged attestation and VCEK derivation [20].
12. Rowhammer - DRAM disturbance errors characterised on commodity modules [17].

## 7. Hand-offs

- Turn a confirmed leak into an end-to-end TEE finding or check the TEE's gate: **tee-security**.
- TCB recovery, microcode/firmware SVN in attestation, SPD/alias checks in boot firmware:
  **firmware-boot-attestation-chain**.
- Buying/building the lab (SGX-Step host, SNP/TDX servers, interposer safety): **research-labs-emulation**.
- Co-tenant leaks between ordinary VMs: **vm-hypervisor-security**; between processes:
  **process-container-sandbox-security**.
- How S4 was added (worked example of extending the taxonomy): **taxonomy-labelling-method**; scoring: **severity-triage-cbss**;
  new papers: **literature-monitoring**; vendor reporting: **disclosure-patch-review**.

## 8. Sources

1. https://cdrdv2-public.intel.com/869103/2026%20WW23%20SoC%20Memory%20Protection%20869103-0011.pdf
2. https://confidentialcomputing.io/wp-content/uploads/sites/10/2023/03/CCC-A-Technical-Analysis-of-Confidential-Computing-v1.3_unlocked.pdf
3. https://tee.fail/
4. https://batteringram.eu/
5. https://docs.kernel.org/security/snp-tdx-threat-model.html
6. https://meltdownattack.com/
7. https://foreshadowattack.eu/
8. https://downfall.page/
9. https://aepicleak.com/
10. https://www.amd.com/en/resources/product-security/bulletin/amd-sb-7008.html
11. https://www.ieee-security.org/TC/SP2015/papers-archived/6949a640.pdf
12. https://github.com/jovanbulck/sgx-step
13. https://services.google.com/fh/files/misc/intel_tdx_-_full_report_041423.pdf
14. https://www.usenix.org/conference/usenixsecurity21/presentation/li-mengyuan
15. https://github.com/AMDESE/AMDSEV
16. https://badram.eu/
17. https://safari.ethz.ch/memory_systems/2018/lib/exe/fetch.php?media=kim-isca14.pdf
18. https://plundervolt.com/
19. https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/tang
20. https://arxiv.org/abs/2108.04575
21. https://tf-a.docs.trustedfirmware.org/en/stable/security_advisories/index.html
22. https://source.android.com/docs/core/virtualization/security
23. https://github.com/keystone-enclave/keystone
24. https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web
25. https://docs.nvidia.com/confidential-computing/virtual-machines/threat-model
26. https://docs.nvidia.com/confidential-computing/overview
27. https://docs.kernel.org/admin-guide/hw-vuln/index.html
28. https://intel.github.io/ccc-linux-guest-hardening-docs/
29. https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/introduction-speculative-side-channel-methods.html
30. https://github.com/intel/security-center/tree/main/advisories
31. https://www.amd.com/en/resources/product-security.html
32. https://developer.arm.com/Arm%20Security%20Center
