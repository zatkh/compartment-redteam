# TEE implementations: facet lookup table

One category (`tee`), thirteen implementations. Facet values are copied from
`compartment_model.yaml` (`tee.implementations`, v0.2) and each row lists the public sources that back it.
Use the row to fill `FORM`, `RCH` and the TM decision (rule R5) before scoring. Cells that the sources do
not settle are marked `[unverified]`.

## Facet table

| Implementation | Form | Isolation root | Reach | Untrusted (declared) | Memory protection | Attestation | Interface | Sources |
|---|---|---|---|---|---|---|---|---|
| intel-sgx | enclave | cpu | host-process | host-os, hypervisor, host-firmware, physical-memory-bus | client (MEE): enc+integrity+freshness; scalable (TME-MK): enc + logical integrity, no physical anti-replay | remote | EENTER/EEXIT/AEX; ECALL/OCALL from EDL | [1][2][3][4] |
| riscv-keystone | enclave | firmware-monitor (M-mode SM) | host-process | host-os | access-control (PMP) | remote | SBI enclave calls; edge calls via shared buffer | [5][6][7] |
| windows-vbs-enclave | enclave | hypervisor | host-process (unless restricted) | host-os | access-control | remote | CallEnclave / enclave exports generated from EDL | [8][9][10] |
| arm-trustzone-a | secure-world | firmware-monitor (EL3) | normal-world | host-os | access-control | none-architectural | SMC (SMCCC); GP TEE Client API; TA commands; RPC to tee-supplicant | [11][12][13] |
| windows-vtl1-trustlets | secure-world | hypervisor | normal-world | host-os | access-control | remote | secure calls VTL0 to Secure Kernel; trustlet IPC | [14] |
| intel-tdx | confidential-vm | cpu-module (TDX module in SEAM) | shared-only | host-os, hypervisor, host-firmware, dma-devices, other-tees | AES-XTS; logical (Li) or cryptographic (Ci) integrity; no physical anti-replay | remote | TDCALL; TDG.VP.VMCALL (GHCI); #VE; SEAMCALL from host | [3][15][16][17][18] |
| amd-sev-snp | confidential-vm | security-processor (ASP) | shared-only | host-os, hypervisor, host-firmware, dma-devices, other-tees | encryption; integrity by RMP access control | remote | VMGEXIT + GHCB; #VC; guest messages to ASP; VMPLs | [16][19][20] |
| arm-cca | confidential-vm | firmware-monitor (RMM + EL3) | shared-only | host-os, hypervisor | access-control (GPT); encryption optional | remote | RSI (realm to RMM); RMI (host to RMM) | [21][22][23] |
| ibm-secure-execution | confidential-vm | firmware-monitor (ultravisor) | shared-only | host-os, hypervisor | access-control | remote | ultravisor calls | [24] |
| android-pkvm | confidential-vm | hypervisor (EL2) | shared-only | host-os | access-control; availability not guaranteed | remote (DICE chain) | hypercalls; virtio over shared memory; vsock | [25][26] |
| aws-nitro-enclaves | confidential-vm | hypervisor (Nitro) | shared-only | host-os (parent instance) | access-control | remote | vsock to parent instance only | [27] |
| apple-sep | coprocessor | security-processor | mailbox-only | host-os (AP kernel) | enc + auth; anti-replay from A11/S4 | none-architectural | mailbox | [28] |
| nvidia-gpu-cc | accelerator | security-processor (GPU RoT) | shared-only | host-os, hypervisor | GPU memory: hardware access control (not encryption); CPU-GPU traffic encrypted | remote | driver in the CVM; encrypted CPU-GPU path | [29][30] |

## Per-implementation notes (R5 and first hunts)

**intel-sgx.** Intel's table: SW attacks protected (confidentiality, integrity, anti-replay); physical
attacks: confidentiality partial, integrity No (Li)/Partial (Ci), anti-replay No [4]. Classic client SGX
had cryptographic freshness; BadRAM only partially replicated MemBuster there [31]. Scalable SGX on DDR4
uses one TME key for all memory, which Battering RAM turned into plaintext read/write [32]; vendors called
physical DRAM attacks out of scope (TM=E) [32]. First hunts: EDL edge calls, OCALL returns, AEX/SSA
handling, sealing policy. See `enclave.md`.

**riscv-keystone.** Security monitor in M-mode uses PMP; no hardware memory encryption, only an example
software encryption using scratchpad SRAM; full security needs platform entropy, measured boot and on-chip
key storage, which no Keystone-specific RoT provides [6]. The repository was archived (Emeritus) on
19 Oct 2026 [6]. PMP isolation was bypassed by memory aliasing with full enclave disclosure and key
extraction (Physical Memory Please, listed on [31]). First hunts: SBI call validation in the SM, edge-call
buffer handling in Eyrie.

**windows-vbs-enclave.** A software-based TEE inside the host app's address space, built on VBS [8].
The enclave can access its containing process unless restricted with `EnclaveRestrictContainingProcessAccess`
or `IMAGE_ENCLAVE_POLICY_STRICT_MEMORY`; the copy APIs still work when restricted [9]. Debuggable policy must
never ship [10]. First hunts: exported routines taking host pointers, direct host-memory reads (double fetch),
debug flag and signing EKUs. See `enclave.md`.

**arm-trustzone-a.** Trusted OS at S-EL1, TAs at S-EL0, monitor at EL3 [33]; TF-A is the reference secure
world firmware [11]. No architectural remote attestation (YAML). Normal-world reach makes OUT/DEP findings
F3 (Boomerang) [34]. First hunts: GP param types [35], TA sessions (HPE) [36], SMC handlers, TA rollback [37].
See `secure-world.md`.

**windows-vtl1-trustlets.** VSM uses the Hyper-V hypervisor and SLAT to create VTLs; VTL1 hosts the Secure
Kernel and IUM and is more privileged than VTL0 [14]. Trustlets complete system calls by marshalling them to
the VTL0 kernel, so every returned value is a G4/Iago surface [14]. Debuggers cannot attach [14].
Reach is normal-world (YAML). Memory-aliasing research on VBS is listed on [31] (Download More RAM).

**intel-tdx.** TCB: TDX module (incl. P-SEAMLDR), ACMs, TD Quoting Enclave (SGX), CPU [17]. Intel's table:
no physical anti-replay [4]. Linux guest model: host DoS out of scope; side channels and host input in scope
[16]. Google's review found 10 confirmed issues among 81 attack vectors; all ACMs share the privileged AC
mode; MCHECK is opaque [17]. TDX and scalable SGX have boot-time alias checks that stopped BadRAM [31].
Interposers are out of the SGX/TDX threat model per TEE.fail [38]. See `confidential-vm.md`.

**amd-sev-snp.** RMP tracks page ownership to stop remapping [19]. Ciphertext side channel (CipherLeaks)
[39] is addressed by Ciphertext Hiding, which does not stop bus interposition [38][19]. BadRAM:
CVE-2024-21944, fixed by firmware validation of SPD at boot [31]; Battering RAM bypasses those checks at
runtime and vendors consider physical DRAM attacks out of scope [32]. AMD-SP voltage glitching extracts
endorsement keys [40]. Linux model: host DoS out of scope [16].

**arm-cca.** Realms in a separate physical address space; firmware handles host requests to manage
realms; host keeps dynamic memory allocation but cannot read realm memory [23]. RMM interface spec [22];
memory encryption contexts (MEC) are covered in Arm's FVP learning path [41]. BadRAM/Battering RAM authors
could not test CCA hardware; alias checks appear required by the spec [31][32].

**ibm-secure-execution.** Protects KVM guest data from inspection or modification by the server environment;
encrypts kernel image, initrd and kernel parameter line; generic SEL guests (z17) have an unencrypted boot
image but keep isolation and integrity; `pvsecret create --disable-dump` prevents hypervisor guest dumps;
attestation can bind to a specific server [24].

**android-pkvm.** Confidentiality and integrity, not availability; EL2 portion about 10 thousand lines vs
about 20 million for Linux; pages wiped before return to host; DICE chain and CDIs per instance; no rollback
protection at encryption-block granularity for encrypted storage; unlocked devices are not trusted [25].

**aws-nitro-enclaves.** Separate hardened VMs; only local socket to the parent; no persistent storage,
interactive access or external networking; up to four enclaves per parent; attestation integrates with
KMS key policies on enclave measurements [27].

**apple-sep.** Dedicated processor (helps against same-core side channels), L4-based sepOS, Memory
Protection Engine with AES XEX + CMAC and anti-replay tree rooted in SRAM (A11/S4+), Boot ROM verifies
sepOS, Boot Monitor on A13+, power/clock monitors stop clocks on illegal operating points [28].
See `coprocessor-accelerator.md`.

**nvidia-gpu-cc.** CPU TEE (TDX or SNP) protections and exclusions follow the CPU vendor; GPU assigned
whole to one CVM; plaintext in GPU memory protected by access control; Hopper multi-GPU PPCIe leaves NVLink
unencrypted; availability depends on the operator [30]. GPU attestation is not bound to the CVM identity,
so it can be relayed from another GPU [38].

## Sources

1. https://arxiv.org/abs/2205.12742
2. https://eprint.iacr.org/2016/086
3. https://cdrdv2-public.intel.com/869103/2026%20WW23%20SoC%20Memory%20Protection%20869103-0011.pdf
4. https://cdrdv2-public.intel.com/869103/2026%20WW23%20SoC%20Memory%20Protection%20869103-0011.pdf (Table 4-1)
5. https://arxiv.org/abs/1907.10119
6. https://github.com/keystone-enclave/keystone
7. https://docs.keystone-enclave.org/en/latest/
8. https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves
9. https://learn.microsoft.com/en-us/windows/win32/api/winenclaveapi/nf-winenclaveapi-enclaverestrictcontainingprocessaccess
10. https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves-dev-guide
11. https://www.trustedfirmware.org/projects/tf-a/
12. https://optee.readthedocs.io/en/4.11.0/architecture/trusted_applications.html
13. https://globalplatform.org/specs-library/tee-client-api-specification/
14. https://learn.microsoft.com/en-us/windows/win32/procthread/isolated-user-mode--ium--processes
15. https://cc-enabling.trustedservices.intel.com/intel-tdx-enabling-guide/01/introduction/
16. https://docs.kernel.org/security/snp-tdx-threat-model.html
17. https://services.google.com/fh/files/misc/intel_tdx_-_full_report_041423.pdf
18. https://arxiv.org/abs/2303.15540
19. https://github.com/AMDESE/AMDSEV
20. https://www.amd.com/content/dam/amd/en/documents/epyc-business-docs/white-papers/SEV-SNP-strengthening-vm-isolation-with-integrity-protection-and-more.pdf
21. https://developer.arm.com/documentation/den0125/latest
22. https://developer.arm.com/documentation/den0137/latest
23. https://www.usenix.org/conference/osdi22/presentation/li
24. https://www.ibm.com/docs/en/linux-on-systems?topic=kvm-secure-execution
25. https://source.android.com/docs/core/virtualization/security
26. https://source.android.com/docs/core/virtualization
27. https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave.html
28. https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web
29. https://docs.nvidia.com/confidential-computing/index.html
30. https://docs.nvidia.com/confidential-computing/virtual-machines/threat-model
31. https://badram.eu/
32. https://batteringram.eu/
33. https://googleprojectzero.blogspot.com/2017/07/trust-issues-exploiting-trustzone-tees.html
34. https://www.ndss-symposium.org/ndss2017/ndss-2017-programme/boomerang-exploiting-semantic-gap-trusted-execution-environments/
35. https://www.usenix.org/conference/usenixsecurity24/presentation/busch-globalconfusion
36. https://www.usenix.org/conference/usenixsecurity20/presentation/suciu
37. https://arxiv.org/abs/1707.05082
38. https://tee.fail/
39. https://www.usenix.org/conference/usenixsecurity21/presentation/li-mengyuan
40. https://arxiv.org/abs/2108.04575
41. https://learn.arm.com/learning-paths/servers-and-cloud-computing/cca-container/
