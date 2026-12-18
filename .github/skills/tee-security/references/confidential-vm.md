# Form: confidential-vm (TDX, SEV-SNP, CCA, IBM SE, pKVM/AVF, Nitro Enclaves; paravisors)

A whole VM or realm is protected from the hypervisor/host (YAML `tee.forms.confidential-vm`). Reach is
`shared-only`: OUT/DEP findings default to F1 and usually make the CVM an oracle. The IN side is the guest
kernel's entire host-facing input surface plus the monitor that enforces isolation.

## The guest's threat model (Linux, x86 CoCo)

The Linux CoCo document adds a misbehaving host to the kernel threat model and lists the attack surface as
every host-facing interface not covered by the CoCo technology: port I/O, MMIO, DMA, PCI config space,
VMM hypercalls, shared pages, injectable interrupts, CoCo-specific hypercalls, and side channels [1].
Firmware, bootloader, kernel image and command line loaded by the host stay untrusted until attested [1].
Threat matrix rows: malicious guest configuration, data in transit to host devices, malformed runtime input,
malicious-but-well-formed runtime input (time, entropy, interrupt timing) [1]. Host DoS is out of scope [1].
Intel's TDX guest hardening documentation covers the device filter, TDVMCALL interfaces, IOMMU, randomness,
TSC/timers, ACPI tables, kernel command line, virtio/shared memory, transient execution, and TD guest
fuzzing [2].

## Implementations

**Intel TDX.** TDs are controlled only by the signed TDX module in SEAM; memory uses TME-MK with either a
SHA256-HMAC (Ci) or an access-control bit (Li) for integrity [3][4]. Intel's table: no physical anti-replay
in either mode [4]. Google Cloud and Project Zero reviewed TDX 1.0 with Intel: 81 potential attack vectors,
10 confirmed issues, 5 defence-in-depth changes; most serious was an ACM interrupt-handling bug on the exit
path; all ACMs share the privileged AC mode; MCHECK (validates BIOS memory configuration, no aliasing) is
encrypted and opaque; many MSRs interact with TDX; Rowhammer was a significant risk [3]. The TCB includes
the TD Quoting Enclave (SGX) [3]. Overview and design survey: [5][6].

**AMD SEV-SNP.** SEV encrypted memory (SEV 1.0), then register state (SEV-ES), then SNP added the Reverse
Map Table to enforce single-owner pages and validate state transitions; Ciphertext Hiding is a development
feature to prevent ciphertext side channels [7][8]. Attacks: SEVered remapping (pre-SNP) [9]; CipherLeaks
on SEV-ES/SNP [10]; WeSee via #VC [11]; Heckler interrupts [12]; One Glitch on the AMD-SP (Zen 1-3) and VCEK
derivation [13]; BadRAM found the RMP unencrypted and replayed launch measurements [14].

**Physical-memory attacks on CVMs (route to hardware-side-channel-fault).** BadRAM (SPD lies about DIMM
size, static aliases; fixed for SNP by firmware SPD validation; TDX's alias checks stopped it) [14];
Battering RAM (sub-$50 DDR4 interposer, dynamic aliases bypass boot-time checks; breaks SNP attestation;
vendors call physical DRAM attacks out of scope) [27]; TEE.fail (DDR5 bus interposer, deterministic
encryption, keys extracted from TDX and from SNP with Ciphertext Hiding; Intel and AMD treat interposers as
out of scope) [28]. Score these with TM from the vendor statement (R5).

**Arm CCA.** Realm world is a new physical address space enforced by hardware; firmware (RMM) handles host
requests; untrusted software keeps memory allocation but cannot read realm memory; the RMM design was
formally verified [15]. Specs and reference RMM: [16][17][18]. FVP lab with attestation tokens and MEC: [19].

**IBM Secure Execution.** z15/LinuxONE III onwards; protects KVM guests from the server environment;
encrypts kernel, initrd and parameter line; generic guests on z17 keep isolation without an encrypted boot
image; dumps can be disabled; attestation can bind to one server [20].

**Android pKVM / AVF.** Stage-2 ownership tracking at EL2; confidentiality and integrity hold even if the
host is compromised; availability is explicitly not provided; physical interrupts are delegated to the host
with effort to limit misuse to DoS; pVM firmware refuses unverified images; DICE CDIs are per instance;
encrypted storage has no block-level rollback protection [21][22].

**AWS Nitro Enclaves.** Hardened, constrained VMs carved from a parent EC2 instance; vsock to the parent
only; no storage, network or interactive access; parent root cannot read enclave memory; attestation ties
KMS operations to enclave measurements [23].

**Paravisors / SVSM.** COCONUT-SVSM provides secure services and device emulation to CVM guests and
requires SEV-SNP VMPLs; MIT-licensed; repository contains `fuzz` and `verification` (Verus) trees [24].
YAML component `paravisor` covers SVSM at VMPL0, VTL2 paravisors and TD-shim.

**Trusted I/O.** PCI-SIG TDISP (ECN, 2022) defines trust establishment between a TEE VM and a device
interface, interconnect protection and trusted attach/detach, built on CMA/SPDM and IDE [25]. NVIDIA GPU CC
is the deployed accelerator case (see `coprocessor-accelerator.md`).

**RISC-V CoVE.** The AP-TEE task group's non-ISA ABI specification for confidential VMs; not ratified [26].

## CVM hunt checklist (adds to SKILL.md section 3)

1. **Enumerate host-to-guest inputs** from [1] and [2]: for each driver/subsystem allowed by the device
   filter, list MMIO/PIO/PCI-config reads and shared-memory structures. G1/G4/E4.
2. **Exception and interrupt handlers** reachable by host injection: #VE (TDX), #VC (SNP), and any vector
   the host may inject; check handlers that copy data or registers between guest and host [11][12]. E2.
3. **Page acceptance and conversion** private<->shared: double accept, accept of host-chosen GPA, guest
   using memory before validation, remap during conversion. O2/E3.
4. **Bounce buffers / SWIOTLB / virtio rings**: copy-then-validate, length fields from the host, descriptor
   chains. O1/G1.
5. **Time, entropy, CPUID, MSR, ACPI** as host-supplied values [1]. E4.
6. **Monitor interfaces** (SEAMCALL/TDCALL, RMI/RSI, ultravisor calls, ASP guest messages): state-machine
   and argument validation, especially transitions where the monitor restores host-supplied state [3]. P5.
7. **Paravisor** (SVSM, VTL2): it is a TEE component with its own gate from the guest and from the host. G*/P5.
8. **Attestation and launch**: is kernel/initrd/cmdline/firmware measured, and does the relying party
   check it [1]? L1. See `attestation-sealing.md`.
9. **Outward**: any CVM service that signs or decrypts for unauthenticated callers is an A1 oracle (F1).

## Sources

1. https://docs.kernel.org/security/snp-tdx-threat-model.html
2. https://intel.github.io/ccc-linux-guest-hardening-docs/
3. https://services.google.com/fh/files/misc/intel_tdx_-_full_report_041423.pdf
4. https://cdrdv2-public.intel.com/869103/2026%20WW23%20SoC%20Memory%20Protection%20869103-0011.pdf
5. https://cc-enabling.trustedservices.intel.com/intel-tdx-enabling-guide/01/introduction/
6. https://arxiv.org/abs/2303.15540
7. https://github.com/AMDESE/AMDSEV
8. https://www.amd.com/content/dam/amd/en/documents/epyc-business-docs/white-papers/SEV-SNP-strengthening-vm-isolation-with-integrity-protection-and-more.pdf
9. https://arxiv.org/abs/1805.09604
10. https://www.usenix.org/conference/usenixsecurity21/presentation/li-mengyuan
11. https://arxiv.org/abs/2404.03526
12. https://arxiv.org/abs/2404.03387
13. https://arxiv.org/abs/2108.04575
14. https://badram.eu/
15. https://www.usenix.org/conference/osdi22/presentation/li
16. https://developer.arm.com/documentation/den0125/latest
17. https://developer.arm.com/documentation/den0137/latest
18. https://github.com/TF-RMM/tf-rmm
19. https://learn.arm.com/learning-paths/servers-and-cloud-computing/cca-container/
20. https://www.ibm.com/docs/en/linux-on-systems?topic=kvm-secure-execution
21. https://source.android.com/docs/core/virtualization/security
22. https://source.android.com/docs/core/virtualization
23. https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave.html
24. https://github.com/coconut-svsm/svsm
25. https://pcisig.com/PCI%20Express/ECN/Base/TEEDeviceInterfaceSecurityProtocol
26. https://github.com/riscv-non-isa/riscv-ap-tee
27. https://batteringram.eu/
28. https://tee.fail/
