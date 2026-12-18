# Form: secure-world (TrustZone-A TEE OSes and TAs; VTL1 Secure Kernel and trustlets)

A secure world is a separate execution world or partition hosting a TEE OS and trusted apps (YAML
`tee.forms.secure-world`). Its defining extra risk is **reach = normal-world**: trusted software can map
normal-world physical memory, so a confused deputy in a TA or trustlet compromises the whole device (F3)
[1]. Its defining IN surface is a large, per-vendor, per-TA command interface.

## Architecture facts to anchor a review

- TrustZone splits each core into Secure and Normal worlds; the trusted OS runs at S-EL1, TAs at S-EL0; on
  Android the two dominant TEEs analysed by Project Zero were Qualcomm QSEE and Trustonic Kinibi [2].
- The thesis notes that TAs' TCB includes everything in secure-EL1 and the EL3 monitor [T].
- TF-A is the reference secure-world software for Armv7-A, Armv8-A and Armv9-A [3]; its advisory list
  (TFV-1 to TFV-16) includes speculative-execution items (TFV-6, -7, -9) [4].
- OP-TEE is the open-source reference TEE OS; its docs describe TA formats and loading [5][6].
- Trusty is Android's TEE OS [7].
- GlobalPlatform defines the TEE Client API (normal-world side) and the TEE system architecture [8][9];
  the Internal Core API (TA side) is where GlobalConfusion located a fail-open type check [10].
- Windows: VSM uses Hyper-V and SLAT to create VTLs; the Secure Kernel and IUM run in VTL1, more privileged
  than VTL0; trustlets marshal system calls to the VTL0 kernel; LSAISO talks to LSASS over RPC and encrypts
  secrets it returns; debuggers cannot attach to IUM processes [11].

## Bug families

| Family | Class | Evidence |
|---|---|---|
| Semantic-gap deputy (TA writes normal-world memory for a caller) | A1, DIR=DEP, F3 | Boomerang: four TEE platforms, two full Android compromises [1] |
| Horizontal privilege escalation (multi-tenant, stateful TAs) | A4, LAT | 19 HPE bugs in 95 TAs on three TrustZone OSes; oracles, DRM decryption, attestation forgery [12] |
| GP parameter type confusion | G1 | fail-open optional check; 14,777 TAs scanned; 14 critical 0-days; fail-safe fix shown on OP-TEE [10] |
| TA memory-safety bugs found by emulation | I1, G1 | PartEmu: 4 TZOSes emulated on QEMU/PANDA; 48 of 194 TAs had previously unknown bugs [13] |
| TA fuzzing on COTS devices | G1, G3 | TEEzz [14][15] |
| Trusted OS bugs on Cortex-M (TrustZone-M) | G1, G3 | SyzTrust: 70 unknown vulnerabilities, 10 CVEs [16] |
| Weak mitigations and trustlet revocation | I2, L3 | Trust Issues: QSEE/Kinibi lag behind modern mitigations; a design issue let old trustlets load [2] |
| Rollback/downgrade of TAs or TEE OS | L3 | same verification key across versions, no rollback prevention; Google, Samsung, Huawei devices [17] |
| Energy-management fault injection | S1/fault | CLKSCREW: kernel driver extracts TrustZone keys and loads self-signed code [18] |
| Systematisation | - | SoK of TrustZone-assisted TEE vulnerabilities [19] |
| Memory aliasing from userspace | S1 | DisARMed (WOOT '26) compromises Linux and TrustZone; listed on [20] |
| VBS memory aliasing | S1 | Download More RAM (USENIX Sec '26) compromises the secure kernel and HVCI; listed on [20] |

## Secure-world hunt checklist (adds to SKILL.md section 3)

1. **Command surface inventory**: list every TA UUID, command ID and parameter signature reachable from
   which normal-world principals (apps, HALs, kernel). Confirm by reading the TA dispatch table; on OP-TEE
   use xtest and custom clients on QEMU [21]. G5.
2. **paramTypes check before use** in every command handler (GP Internal Core API) [10]. G1.
3. **Every normal-world address the TA touches** (memrefs, shared buffers, physical addresses passed in
   values): is it restricted to memory the caller may access? This is the Boomerang check [1]. A1, F3.
4. **Session state and tenancy**: can session B observe or reuse state from session A (keys, nonces,
   handles); is the TA a signing/decryption oracle for any caller [12]? A4.
5. **SMC handlers and TEE OS syscalls** from TAs: argument validation, pointer ranges, world-switch
   register state. G1/P5.
6. **RPC back to the normal world** (tee-supplicant file system, time, RPMB proxy): treat replies as
   hostile (G4); check sealed-storage freshness (L3).
7. **Rollback**: does the loader enforce a monotonic version/SVN per TA and TEE OS, or can older signed
   images load [17][2]? L3.
8. **Mitigations inside the secure world**: ASLR, stack canaries, W^X for TAs and the TEE OS [2]. I2
   (amplifier, raises CX/CD judgement).
9. **Trustlets (VTL1)**: identify every value the trustlet takes from the VTL0 kernel via marshalled
   syscalls and every RPC message from the VTL0 partner process [11]. G4, G1.
10. **Energy/clock interfaces** exposed to the normal-world kernel: hand to hardware-side-channel-fault [18].

## Sources

[T] Owner's thesis, `thesis.txt` lines 384-440 (TA privilege layers and TCB).
1. https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/boomerang-exploiting-semantic-gap-trusted-execution-environments/
2. https://googleprojectzero.blogspot.com/2017/07/trust-issues-exploiting-trustzone-tees.html
3. https://www.trustedfirmware.org/projects/tf-a/
4. https://tf-a.docs.trustedfirmware.org/en/stable/security_advisories/index.html
5. https://optee.readthedocs.io/en/4.11.0/architecture/trusted_applications.html
6. https://github.com/OP-TEE/optee_os
7. https://source.android.com/docs/security/features/trusty
8. https://globalplatform.org/specs-library/tee-client-api-specification/
9. https://globalplatform.org/specs-library/tee-system-architecture/
10. https://www.usenix.org/conference/usenixsecurity24/presentation/busch-globalconfusion
11. https://learn.microsoft.com/en-us/windows/win32/procthread/isolated-user-mode--ium--processes
12. https://www.usenix.org/conference/usenixsecurity20/presentation/suciu
13. https://www.usenix.org/conference/usenixsecurity20/presentation/harrison
14. https://ieeexplore.ieee.org/document/10179302
15. https://github.com/HexHive/teezz-fuzzer
16. https://arxiv.org/abs/2309.14742
17. https://arxiv.org/abs/1707.05082
18. https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/tang
19. https://ieeexplore.ieee.org/document/9152801
20. https://badram.eu/
21. https://optee.readthedocs.io/en/latest/building/devices/qemu.html
