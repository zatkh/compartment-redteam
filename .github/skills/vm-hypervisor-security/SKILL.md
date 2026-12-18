---
name: vm-hypervisor-security
user-invocable: false
description: >
  Hunt logical and systematic trust-boundary bugs where a guest VM, microVM or unikernel guest attacks the
  hypervisor, the VMM/device model, host-side helpers or peer guests (category vm, archetype Contain,
  direction OUT/LAT). Covers Xen, KVM, Hyper-V (public architecture only), QEMU, Firecracker, Cloud
  Hypervisor, virtio/vhost, emulated devices, IOMMU/DMA, nested virtualisation, live migration and
  snapshots, microVM jailers and unikernel guests. Use it when the target isolates untrusted code with
  hardware virtualisation. Do NOT use it when the guest is the protected party (confidential VMs, realms,
  pKVM protected VMs, Nitro Enclaves): that is a TEE form, use tee-security. For container runtimes that
  happen to run inside a VM use process-container-sandbox-security first; for firmware/boot chains use
  firmware-boot-attestation-chain; for microarchitectural leaks use hardware-side-channel-fault.
---

# VM, hypervisor and microVM security

Authorised research only: test hypervisors, VMMs and hosts you own or are permitted to test, keep findings
embargoed, report through the vendor's coordinated disclosure process. No weaponised exploit code here.

Internal overlay: if `SVKB_PRIVATE_DIR` is set, also load `vm-hypervisor-security.internal.md` from it.

## 1. Scope and mental model

| Model field | Value for this skill | Note |
|---|---|---|
| Category | `vm` (compartment_model.yaml `categories.vm`) | hypervisor + VMM/device model mediate; second-stage translation and IOMMU enforce |
| Archetype | `C` Contain | host is more privileged; the guest controls none of the host's environment |
| Typical direction | `OUT` (guest to VMM/hypervisor), `LAT` (guest to guest via shared backend) | `DEP` when a host-side helper acts for the guest |
| Families | `vm-xen-hypervisor`, `vm-xen-device-model`, `vm-xen-pv-backend`, `vm-xen-toolstack`, `vm-hypervisor`, `vm-microvm-vmm`, `vm-container` | use exact ids from the YAML |
| Dominant classes | `G1` shape (device/virtqueue parsing), `G3` order/state machine (device and nested-virt state), `O1` double fetch from guest memory, `P5` enforcement-TCB compromise, `L2` snapshot/clone uniqueness, `I2`/`I3` for unikernels | R1: `E*` classes apply only with a malicious backend/driver domain |

Baseline controls to compare against: NIST SP 800-125 [6].

Mental model: a VM boundary is a stack, not one wall. Count the layers between guest code and host
authority: (1) hypervisor exit handlers and hypercalls, (2) the VMM process and its device models,
(3) host-side helpers (file sharing daemons, socket/vsock relays, network backends), (4) the confinement
around the VMM (unprivileged user, namespaces, seccomp, MAC), (5) the control plane that creates VMs.
A KVM bug skips layer 4 entirely, because the VMM sandbox cannot confine kernel code [12]. QEMU's own
security policy says the guest, user-facing interfaces, network protocols (including live migration),
user-supplied files and passthrough devices are untrusted in the virtualisation use case [1].

Confidential VMs invert the relation (guest protected from host). That is `tee` with
`form: confidential-vm`; hand off to **tee-security**.

## 2. Attack surface map

| Interface | Untrusted side | Typical bug classes | Public example |
|---|---|---|---|
| Emulated legacy devices (FDC, IDE, USB, NIC models) | guest kernel | `G1`, `I1` -> `P5` | VENOM: QEMU floppy controller out-of-bounds write reachable by guest users, affected Xen and KVM, CVE-2015-3456 [10] |
| virtio queues and descriptor chains | guest driver | `G1`, `O1` (re-reading descriptors from guest memory), `G3` | Morphuzz fuzzed 33 virtual devices in QEMU and bhyve and reported 110 crashes [15] |
| PIO/MMIO/DMA input spaces of any device | guest | `G1`, `G3` | QEMU's generic-fuzz target covers PIO, MMIO and DMA input spaces [13] |
| Hypercalls and VM-exit handlers | guest kernel | `G1`, `G5`, `P5` | Xen publishes every hypervisor flaw as an XSA [3][4] |
| Nested virtualisation (VMCS/VMCB emulation) | L1 guest hypervisor | `O1`, `G3`, `L4` | CVE-2021-29657: KVM nested SVM checked guest-memory VMCB fields then re-read them (TOCTOU), leading to host MSR access and a full escape [12] |
| VMM control API (Unix socket, QMP/HMP monitor) | whoever can connect | `G5`, `A1`, `P4` | QEMU warns the monitor has the privileges of the QEMU user and must not be exposed over unauthenticated transports [1] |
| vhost-user / vfio-user backends | separate process sharing guest memory | `O2`, `P3` | QEMU states there is no security boundary between QEMU and these backends [1] |
| Host-side helpers (virtio-fs daemons, vsock/socket relays, egress proxies) | guest-chosen paths and names | `G2`, `O1`, `A1` | path resolution must be atomic; see `openat2` `RESOLVE_IN_ROOT`/`RESOLVE_BENEATH`, and magic links in /proc can point outside a container [25] |
| IOMMU / device passthrough (VFIO) | guest driving a real device | `O2`, `P4`, `S3` | QEMU lists passthrough devices as untrusted [1] |
| Live migration and snapshots | migration stream, snapshot files, clones | `L2`, `L3`, `G1` | QEMU lists live migration among untrusted network protocols and requires TLS on untrusted networks [1] |
| microVM jailer and seccomp policy | VMM after compromise | `P4`, `A2` | Firecracker runs each VMM in a jailer with seccomp as a second containment layer [7][8] |
| Unikernel guest | application = kernel | `I2`, `I3` | NCC Group assessed unikernels and found missing standard hardening such as ASLR and W^X [11] |

## 3. Hunt checklist

1. **Enumerate the device model that is actually reachable.** List every device attached by default
   (`-device help`, `info qtree`, VMM config). Flag legacy devices nobody needs (VENOM was a floppy
   controller [10]). Confirm: device appears in guest PCI/ISA enumeration. Tool: VMM CLI, guest `lspci`.
2. **Check the QEMU security boundary before reporting.** QEMU support covers only a virtualisation
   accelerator (KVM/HVF) plus listed machine types (for x86: `microvm`, `pc`, `q35`, Xen variants); TCG and
   other machine types are not security-supported [1]. QEMU also marks secure device types and offers
   `-compat insecure-input=reject` to refuse non-secure types [1]. Confirm: `-device help` shows the
   `secure` flag. Tool: QEMU binary.
3. **Guest-privilege gate.** For QEMU, asserts/aborts or degraded device behaviour triggerable only by
   guest root are treated as hardening bugs, not security bugs; triggerable by an unprivileged guest
   account may qualify [1]. Record which guest privilege your trigger needs (CBSS `AP`).
4. **Double fetch from guest memory.** For every handler that reads a guest-memory structure (virtqueue
   descriptors, VMCB/VMCS shadows, request headers), check it copies once and validates the copy
   [12][21]. Confirm: race the field from a second vCPU in a harness guest. Tool: manual review + a
   2-vCPU flipping test; `O1`.
5. **Device state machines.** Model each device's states (reset, enabled, DMA in flight, hot-unplug).
   Look for operations allowed in the wrong state, re-entrancy (device DMA targeting its own MMIO), and
   stale pointers after reset. Confirm: qtest reproducer [13]. Tool: QEMU qtest/generic-fuzz; `G3`.
6. **Nested virtualisation.** If nested is enabled (KVM enables it by default unless disabled [12]),
   review every field of the L1-supplied control structure that is copied into the hardware structure,
   and every lifecycle transition (enter, exit, free nested state). Tool: HyperPill snapshot fuzzing [14],
   manual review; `O1`/`G3`/`L4`.
7. **Hypercall and exit-handler argument validation.** For Xen, use the XSA corpus to list previously
   broken hypercalls and grep for siblings [3]; for KVM, map the ioctl/exit paths in the KVM API [2].
   Tool: syzkaller with syzlang descriptions for the host-side `/dev/kvm` API [16][17]; HyperPill for
   guest-side input spaces across PIO/MMIO/hypercalls/DMA [14]. Report KVM bugs per the kernel process [22];
   classify races as CWE-367 [23].
8. **Host-side helpers (highest yield for microVM sandboxes).** For every daemon that resolves a
   guest-supplied path or name: is resolution done with `openat2` `RESOLVE_IN_ROOT`/`RESOLVE_BENEATH` +
   `RESOLVE_NO_MAGICLINKS`, or by check-then-open [25]? Does a relay check a path then reconnect by name?
   Confirm: symlink-swap race from inside the guest on a shared directory. Tool: race harness; `G2`/`O1`.
9. **VMM confinement (the CD field).** Verify the VMM runs unprivileged, in namespaces, with seccomp and
   MAC, as QEMU recommends [1] and Firecracker's jailer provides [7]. Diff the live seccomp filter against
   the documented one [24]. Confirm: `/proc/<vmm>/status` (Seccomp, NoNewPrivs), namespace inodes. `P4`.
10. **Control API exposure.** Who can reach the VMM socket or QEMU monitor from the guest side or a
    co-tenant? Monitor commands can open host files and spawn processes [1]. `G5`/`A1`.
11. **Snapshot, clone and migration.** Clone a VM twice from one snapshot and diff RNG output, keys,
    tokens, machine IDs; feed corrupted snapshot/migration streams to the restore path. QEMU treats
    migration-stream manipulation as out of scope when its architecture guidance (TLS, trusted management)
    is followed [1], so frame findings as `L2` uniqueness or deployment `P4`. Firecracker documents clone
    uniqueness considerations [unverified: page not fetchable here]. `L2`/`L3`.
12. **IOMMU and passthrough.** Check that passthrough devices sit in their own IOMMU groups and cannot DMA
    into host or peer memory; check interrupt remapping. Tool: host `iommu_groups` sysfs review. `O2`/`P4`.
13. **Unikernel guests.** Check for ASLR, W^X, stack canaries and guard pages in the image; a single
    memory bug is whole-guest control (`I3`) [11]. Tool: `checksec`-style ELF review of the image.
14. **Hyper-V (public docs only).** Map the root partition, child partitions, VMBus channels and
    virtualisation service providers/clients from the public architecture page [5]; target VSP message
    parsing and channel lifecycle (`G1`, `G3`). HyperPill reported bugs in Hyper-V as well as QEMU and macOS
    Virtualization Framework [14].
15. **Write the invariant before the fuzzer.** For each interface state one checkable invariant
    (e.g. "a descriptor length is validated against the buffer the host mapped, once"). Then fuzz to break
    it and keep the invariant as a regression assertion.

## 4. Tools and harnesses

| Tool | Link | Good for | Licence |
|---|---|---|---|
| QEMU fuzzing (libFuzzer, qtest, generic-fuzz, OSS-Fuzz) | [13] | device PIO/MMIO/DMA fuzzing, reproducer minimisation | see QEMU repo |
| HyperPill | [14] | snapshot fuzzing of arbitrary (incl. closed-source) hypervisors via the hardware-virtualisation interface | see paper |
| Morphuzz | [15] | generic virtual-device fuzzing in QEMU/bhyve without per-device specs | see paper |
| Nyx | [18] | snapshot-based hypervisor/device fuzzing | see site |
| kAFL | [19] | VM-based kernel/firmware fuzzing with fast snapshots | see repo |
| syzkaller + syzlang | [16][17] | host-kernel `/dev/kvm` ioctl surface | see repo |
| Firecracker / Cloud Hypervisor sources | [9][20] | Rust VMM reference designs; Cloud Hypervisor ships a `fuzz/` directory | see repos |
| KB tools | `sandbox-vuln-kb` skill | `kbq.py surface <product>`, `kbq.py variants <seed>` | - |

## 5. Severity notes (CBSS v0.2)

- Vector: `CBSS:0.2/CAT:vm/ARC:C/CLS:<cls>/CH:<ch>/OL:<C|A|P|V>/F:<1-4>/DIR:OUT/CD/CX/AP/TM/BR/PS/DT`.
  Level = base(OL,F) - min(CD,2) - [CX>=1] - [AP in X,U], floor 1 (compartment_model.yaml `cbss`).
- `OL`: control of the VMM process is `C` for that VMM; control of the hypervisor or host kernel is `C` at
  `F:3` (every guest on the host) [12].
- `CD`: count layers still standing. A device-model bug in a jailed, seccomp-confined VMM leaves `CD>=1`;
  a KVM or Xen hypervisor bug leaves `CD:0` because nothing sits below it [12].
- `AP`: a guest kernel/root attacker is the baseline adversary for a VM (`B`); a bug that needs a
  non-default device, nested virtualisation turned on by the operator, or a management action is `X`/`U`.
- `TM` per R5: QEMU TCG or non-listed machine types are outside the declared model (`TM:E` -> Advisory)
  [1]; vhost-user backend crashes of QEMU are declared non-boundary [1]. Guest-root-only aborts are `V`
  and usually hardening per QEMU policy [1].
- `BR`: `P` for hypervisor/VMM code; `I` for one deployment's misconfigured jailer (`P4`).
- Worked example (illustrative): device-model memory corruption giving code execution in an unconfined
  VMM running as root: `OL:C F:3 CD:0 CX:0 AP:B` -> 5 Critical. Same bug in a per-VM jailed VMM:
  `OL:C F:1 CD:1` -> 3 Medium; escalate only if you also show the jail escape (`CX` drops to 0 by chaining).

## 6. Public case studies

1. VENOM (CVE-2015-3456): legacy floppy controller in QEMU reachable from guests on Xen and KVM [10].
2. CVE-2021-29657 "An EPYC escape": KVM-only nested-SVM TOCTOU to host compromise, no QEMU bug needed [12].
3. HyperPill: 26 new bugs across QEMU, Hyper-V and macOS Virtualization Framework [14].
4. Morphuzz: 110 crashes across 33 QEMU/bhyve devices without device specs [15].
5. Xen Security Advisories: the public XSA corpus for hypervisor, PV backend, device-model and toolstack
   variants [3]; disclosure process in [4].
6. NCC Group unikernel assessment: unikernels lacking standard mitigations [11].
7. Kata Containers 2020 chain (KB `CVE-2020-2023`): container -> guest via an unenforced device cgroup,
   then guest -> host via a rootfs symlink; config translation between layers defeated both
   [unverified link; see KB record].
8. Firecracker design and NSDI paper: minimal device model plus jailer as defence in depth for
   multi-tenant serverless [7][8].

## 7. Hand-offs

- Guest is the protected party (CVM, realm, pKVM pVM, Nitro Enclave): **tee-security**.
- Container runtime, gVisor or namespace sandbox inside or beside the VM: **process-container-sandbox-security**.
- Hosted AI-agent sandboxes on microVMs: **ai-agent-sandbox-security** (keeps `CAT:vm` for VM findings).
- Microarchitectural cross-VM leakage (`S1`): **hardware-side-channel-fault**.
- Boot firmware, measured boot, guest firmware: **firmware-boot-attestation-chain**.
- Harness building: **boundary-fuzzing**; device/nested state machines: **formal-modelling-for-boundaries**;
  sibling bugs from an XSA or CVE: **variant-analysis**; scoring: **severity-triage-cbss**;
  report and patch check: **disclosure-patch-review**; lab setup: **research-labs-emulation**.
- Platform lessons: stack map and fan-out **substrate-mapping-and-blast-radius**; host-side helpers, proxies and
  in-guest agents **out-of-sandbox-mediators**; snapshots, clones and pools **sandbox-lifecycle-and-pool-security**.
- Kernel-less micro-VMs (host functions as the whole boundary): `references/kernelless-microvm-host-functions.md`.

## 8. Sources

1. QEMU security requirements and architecture: https://www.qemu.org/docs/master/system/security.html
2. KVM API: https://docs.kernel.org/virt/kvm/api.html
3. Xen Security Advisories: https://xenbits.xen.org/xsa/
4. Xen security policy: https://xenproject.org/developers/security-policy/
5. Hyper-V architecture (Microsoft Learn): https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/reference/hyper-v-architecture
6. NIST SP 800-125, Guide to Security for Full Virtualization Technologies: https://csrc.nist.gov/pubs/sp/800/125/final
7. Firecracker design: https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md
8. Agache et al., Firecracker (NSDI 2020): https://www.usenix.org/conference/nsdi20/presentation/agache
9. Firecracker repository: https://github.com/firecracker-microvm/firecracker
10. CVE-2015-3456 (VENOM): https://nvd.nist.gov/vuln/detail/CVE-2015-3456
11. NCC Group, Assessing Unikernel Security: https://www.nccgroup.com/media/tgsj1css/_ncc_group-assessing_unikernel_security.pdf
12. Project Zero, An EPYC escape (CVE-2021-29657): https://googleprojectzero.blogspot.com/2021/06/an-epyc-escape-case-study-of-kvm.html
13. QEMU fuzzing: https://www.qemu.org/docs/master/devel/testing/fuzzing.html
14. HyperPill (USENIX Security 2024): https://www.usenix.org/conference/usenixsecurity24/presentation/bulekov
15. Morphuzz (USENIX Security 2022): https://www.usenix.org/conference/usenixsecurity22/presentation/bulekov
16. syzkaller: https://github.com/google/syzkaller
17. syzlang descriptions: https://github.com/google/syzkaller/blob/master/docs/syscall_descriptions.md
18. Nyx: https://nyx-fuzz.com/
19. kAFL: https://github.com/IntelLabs/kAFL
20. Cloud Hypervisor: https://github.com/cloud-hypervisor/cloud-hypervisor
21. Wang et al., double-fetch bugs (USENIX Security 2017): https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/wang-pengfei
22. Linux kernel security bug reporting (KVM): https://docs.kernel.org/process/security-bugs.html
23. CWE-367 TOCTOU: https://cwe.mitre.org/data/definitions/367.html
24. seccomp filter: https://docs.kernel.org/userspace-api/seccomp_filter.html
25. openat2(2): https://man7.org/linux/man-pages/man2/openat2.2.html

See `references/vm-notes.md` for NIST SP 800-125 use, the Xen XSA workflow, the KVM API map and the
microVM design checklist.
