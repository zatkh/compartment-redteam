---
name: firmware-boot-attestation-chain
user-invocable: false
description: >-
  Audit the chain that makes isolation trustworthy before and below it: secure and measured boot, platform
  firmware resiliency (NIST SP 800-193), DICE and Caliptra roots of trust for measurement, Microsoft Pluton
  (public Learn facts), TF-A secure-world firmware, UEFI DXE attack surface (LogoFAIL image parsers, ESP and
  NVRAM inputs, capsules), CPU-vendor loaders and validators that root TEEs (TDX ACMs/SEAM loaders/MCHECK,
  AMD-SP firmware), rollback/anti-downgrade, and how measurements flow into TEE attestation. Use it when a
  finding concerns who verifies or measures which stage, unmeasured inputs to early code, SVN/rollback,
  or the binding from boot state to attestation evidence. Do NOT use it for TEE gate/shared-memory bugs
  (use tee-security), microarchitectural/physical/fault attacks (use hardware-side-channel-fault), lab
  construction (use research-labs-emulation) or hypervisor runtime escapes (use vm-hypervisor-security).
---

# Firmware, boot and the attestation chain of trust

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `firmware-boot-attestation-chain.internal.md` from it.

Safety: flash, SPI and firmware experiments only on owned or authorised hardware; keep recovery images;
never test against production signing keys; coordinate disclosure with the IBV/OEM/silicon vendor.

## 1. Scope and mental model

- **Where it sits.** Firmware is either the **isolation root** of a TEE (YAML facet `isolation_root`:
  firmware-monitor, security-processor, cpu-module) or an **untrusted** party the TEE must survive
  (`untrusted: host-firmware` for SGX, TDX and SEV-SNP). Bugs in the root are class **P5**
  (enforcement-TCB compromise, V4); gaps between what is measured and what runs are **L1**; rollback and
  sealed-state freshness are **L3**. Boot-time configuration that a validator should have rejected is **P4**.
- **Direction.** IN (firmware or loader input into the protected stage) and DEP (a privileged loader or
  ACM acting on attacker-controlled state). Persistence (PS=P) is typical.
- **Three questions per stage.** (1) Who verifies it before it runs, against which key and which minimum
  version? (2) What is measured, into which register/log, and who appraises it? (3) Which inputs does it
  consume that are neither verified nor measured (config variables, images, tables, memory topology)?
- **Resiliency frame.** NIST SP 800-193 organises platform firmware security as protect, detect and recover
  [1]. DICE builds device identity and attestation from minimal silicon [2]; Caliptra is open RoT-for-
  measurement IP and firmware for datacenter SoCs providing identity, measured boot and attestation [3].

## 2. Attack surface map

| Interface / stage | Untrusted input | Classes | Public example |
|---|---|---|---|
| UEFI DXE image parsers (boot logo) | logo from ESP, NVRAM variable or capsule | P5 (I1 in firmware), L1 | LogoFAIL: 29 unique crashes, 15 exploitable, across Insyde/AMI/Phoenix parsers; Secure Boot and Boot Guard bypass when the logo is outside verified regions [4] |
| SPI flash regions not covered by verified boot | physical SPI programmer | L1, P5 | LogoFAIL physical vector [4] |
| BIOS-set configuration consumed by TEE validators | MSRs, memory map, SPD, uncore registers | P4, P5 | TDX: MCHECK validates BIOS memory configuration but is encrypted/opaque [5]; BadRAM: SPD lies, fixed by firmware validation [6] |
| Authenticated Code Modules (ACMs) | host registers on entry/exit | P5 | NP-SEAMLDR exit path restored a host GDT, faulted in AC mode; all ACMs share AC privileges [5] |
| SMM | SMI requests from OS | P5 | SMM persists past boot and can attack the TDX module and running TDs [5] |
| Security-processor firmware (AMD-SP) | voltage glitching; memory aliasing | P5, L1 | One Glitch: custom SEV firmware, endorsement keys, VCEK derivation [7]; ASPBreaker jailbreak listed on [6] |
| EL3 / secure-world firmware (TF-A) | SMC arguments from normal world | P5, G1 | TF-A advisories TFV-1..16 [8][9] |
| TA / TEE OS loader | old signed images | L3 | TrustZone downgrade [10]; trustlet revocation weakness [11] |
| CVM launch: firmware, kernel, initrd, cmdline supplied by host | host VMM | L1 | Linux CoCo: untrusted until attested [12]; IBM SE encrypts kernel/initrd/parm line [13] |
| Launch measurement in a TEE | physical replay | L1 | BadRAM/Battering RAM replay SNP launch digests [6][14] |
| Operating-point controls (undervolting) | privileged OS | P5, L1 | Plundervolt fix: microcode + BIOS disable, reflected in attestation [15] |
| pVM boot chain | modified instance.img, images | L1, L3 | pvmfw refuses unverified images; DICE per stage; sealing secret per instance [16] |
| Security processor firmware updates (Pluton) | old firmware, update channel | L3 | verifies integrity and uses rollback protection; updates via Windows Update and UEFI capsule [17] |

## 3. Hunt checklist

1. **Draw the chain.** For the target platform list every stage from ROM to workload (ROM, ACM/boot
   guard, firmware volumes, DXE drivers, option ROMs, bootloader, kernel, TEE monitor/module, TEE OS,
   TAs/guest). For each: verifier, key, SVN source, measurement register, appraiser. Tools: UEFI image
   extraction and efiXplorer for DXE modules [18]; vendor docs for TEE loaders [5][16].
2. **Unverified, unmeasured inputs.** Logo images, NVRAM variables, ESP files, ACPI tables, SPD/memory
   topology, kernel cmdline. Confirm data flow from input to parser (LogoFAIL used a bottom-up search from
   parser to image source) [4]. Then fuzz the parser in emulation (LibAFL-based harness as in [4][19]).
3. **Verified-boot coverage.** Are the regions holding parser inputs inside Boot Guard / hardware-verified
   ranges? Confirm by comparing flash layout with the verified-region map [4]. CHIPSEC's test suite
   assesses hardware configuration and system firmware (BIOS/UEFI) [20].
4. **Loader transitions.** For each privileged loader (ACM, SEAM loader, EL3 handoff, pvmfw), review entry
   and exit for host-controlled state used while still privileged (descriptor tables, interrupts, MSRs,
   performance-monitoring configuration) [5]. P5.
5. **Validator completeness.** What does the TEE's configuration validator check (memory aliasing, ECC,
   DMA protection, locks)? Is it auditable? MCHECK is opaque; BadRAM showed SPD must be treated as
   untrusted [5][6]. P4/P5.
6. **Rollback.** Per stage: monotonic SVN, fuse/RPMB-backed counter, and whether the attested version is
   the lowest that ran in this boot (TDX enforces anti-rollback and anti-spoofing for NP-SEAMLDR) [5].
   Test by loading an older signed image (TrustZone downgrade pattern) [10]. L3.
7. **Measurement to attestation.** Does the TEE quote include firmware/microcode/TCB SVNs, debug state,
   undervolt-disable state and launch configuration, and does the verifier enforce them [15][21]? L1.
8. **Security-processor firmware.** Can an old vulnerable firmware be used to subvert a patched one
   (forward security)? ASPBreaker reports exactly this for SEV-SNP [6]. Are endorsement keys bound to
   firmware version (VCEK) and can they be re-derived after a compromise [7]?
9. **Update channels.** Capsule updates and OS-delivered firmware (Pluton via Windows Update [17]): signed,
   version-checked, and covered by rollback protection?
10. **Recovery.** NIST SP 800-193 recovery: can the platform return to a known-good image after a
    detected compromise, and is that path itself verified [1]?

## 4. Tools and harnesses

| Tool | Good for | Licence (from source) |
|---|---|---|
| CHIPSEC [20] | platform/firmware configuration tests, low-level interface access, forensics; Windows, Linux, UEFI shell; "use at your own risk" | GPL-2.0 |
| efiXplorer [18] | IDA plugin/loader for UEFI firmware RE automation | GPL-3.0 |
| LibAFL [19] | building emulation-based firmware parser fuzzers (as used for LogoFAIL) | see repo |
| kAFL/Nyx [22] | fuzzing UEFI OVMF, TDVF and other x86 firmware in VMs; needs Intel PT | MIT |
| Caliptra repos [3] | open RTM spec, RTL, ROM/FMC/runtime firmware, DICE Protection Environment | Apache-2.0 |
| canonical/tdx [21] | TD event log and RTMR inspection (`tdeventlog`), attestation flow | GPL-3.0 / Apache-2.0 |
| AMDSEV [23] | SEV firmware/PSP bootloader versions, host readiness | MIT |

## 5. Severity notes (CBSS v0.2)

- BR=H for silicon, microcode, ACM, security-processor firmware; BR=P for TEE OS/monitor software;
  PS=P for implants that survive reboot; DT=N is common below the OS.
- Fan-out: a root-of-trust or loader bug that compromises every TEE on a host is F3; one that forges
  attestation or endorsement keys usable elsewhere is F4 [7].
- TM: firmware is in the untrusted set of SGX/TDX/SNP, so "malicious BIOS breaks the TEE" is in-model (I)
  for them [5]; for TrustZone-A the EL3 firmware is the root, so its bugs are P5 in the TCB.
- AP=X when the attack needs admin/root first (LogoFAIL needs administrator to plant the logo) [4].

| Finding shape | Vector | Tier |
|---|---|---|
| Loader/ACM bug compromises all TDs on a host | `CBSS:0.2/CAT:tee/ARC:S/CLS:P5/CH:G/OL:C/F:3/DIR:IN/CD:0/CX:0/AP:B/TM:I/BR:H/PS:T/DT:N/FORM:confidential-vm/RCH:shared-only` | Critical |
| TA/TEE OS downgrade enables old exploit (needs root) | `CBSS:0.2/CAT:tee/ARC:S/CLS:L3/CH:L/OL:C/F:3/DIR:IN/CD:0/CX:0/AP:X/TM:G/BR:P/PS:P/DT:N/FORM:secure-world/RCH:normal-world` | High |
| Launch-measurement gap lets a modified guest attest as genuine | `CBSS:0.2/CAT:tee/ARC:S/CLS:L1/CH:L/OL:C/F:1/DIR:IN/CD:0/CX:0/AP:X/TM:I/BR:H/PS:P/DT:N/FORM:confidential-vm/RCH:shared-only` | Medium |
| DXE parser bug from admin-planted logo (host platform) | `CBSS:0.2/CAT:-/ARC:C/CLS:P5/CH:O/OL:C/F:3/DIR:IN/CD:0/CX:0/AP:X/TM:I/BR:H/PS:P/DT:N` | High |

## 6. Public case studies

1. LogoFAIL - image parsers in IBV firmware; data-only boot-time code execution; Secure Boot/Boot Guard bypass [4].
2. Google/Intel TDX review - ACM exit-path interrupt hijack; transfer-VMCS performance-monitoring bug reaching P-SEAMLDR; opaque MCHECK [5].
3. BadRAM - BIOS-time SPD trust; AMD firmware now validates SPD at boot [6].
4. One Glitch - AMD-SP glitch to custom SEV firmware; VCEK derivation for arbitrary firmware versions [7].
5. Downgrade attack on TrustZone - shared verification keys, no rollback prevention [10].
6. Trust Issues - TrustZone trustlet revocation design issue affecting QSEE and Kinibi devices [11].
7. Plundervolt - fix requires microcode + BIOS; attestation reflects the disabled interface [15].
8. TF-A advisories - 16 advisories from 2016 CVEs to 2026 CVEs in reference secure-world firmware [9].
9. Battering RAM - runtime aliasing defeats boot-time alias checks; SNP launch digest replay [14].
10. TEE.fail - layered TPM attestation in a TDX deployment forged once TDX attestation fell [24].

## 7. Hand-offs

- TEE gate, sealing and attestation verifier logic: **tee-security** (`references/attestation-sealing.md`).
- Glitching, undervolting, aliasing and interposers: **hardware-side-channel-fault**.
- QEMU/OVMF/FVP/TDX/SNP lab builds: **research-labs-emulation**; fuzzing campaigns: **boundary-fuzzing**.
- Loader state machines and attestation protocols: **formal-modelling-for-boundaries**.
- Vendor and IBV coordination: **disclosure-patch-review**; variants across IBVs/OEMs: **variant-analysis**.

## 8. Sources

1. https://csrc.nist.gov/pubs/sp/800/193/final
2. https://trustedcomputinggroup.org/work-groups/dice-architectures/
3. https://github.com/chipsalliance/Caliptra
4. https://www.binarly.io/blog/finding-logofail-the-dangers-of-image-parsing-during-system-boot
5. https://services.google.com/fh/files/misc/intel_tdx_-_full_report_041423.pdf
6. https://badram.eu/
7. https://arxiv.org/abs/2108.04575
8. https://www.trustedfirmware.org/projects/tf-a/
9. https://tf-a.docs.trustedfirmware.org/en/stable/security_advisories/index.html
10. https://arxiv.org/abs/1707.05082
11. https://googleprojectzero.blogspot.com/2017/07/trust-issues-exploiting-trustzone-tees.html
12. https://docs.kernel.org/security/snp-tdx-threat-model.html
13. https://www.ibm.com/docs/en/linux-on-systems?topic=kvm-secure-execution
14. https://batteringram.eu/
15. https://plundervolt.com/
16. https://source.android.com/docs/core/virtualization/security
17. https://learn.microsoft.com/en-us/windows/security/hardware-security/pluton/microsoft-pluton-security-processor
18. https://github.com/binarly-io/efiXplorer
19. https://github.com/AFLplusplus/LibAFL
20. https://github.com/chipsec/chipsec
21. https://github.com/canonical/tdx
22. https://github.com/IntelLabs/kAFL
23. https://github.com/AMDESE/AMDSEV
24. https://tee.fail/
