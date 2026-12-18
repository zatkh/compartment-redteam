# VM hunting notes (depth for vm-hypervisor-security)

Same citation rules as SKILL.md. Numbers refer to the source list at the end of this file.

## A. Using the Xen XSA corpus for variant hunting

1. Pull the XSA index [1] and bucket each advisory by family from compartment_model.yaml:
   `vm-xen-hypervisor` (hypercalls, PV page-table handling, HVM emulation), `vm-xen-device-model`
   (QEMU used for HVM guests), `vm-xen-pv-backend` (blkback/netback and other driver-domain backends),
   `vm-xen-toolstack` (libxl/xl and management).
2. For each bucket list the violated assumption (shape/order/timing/provenance) and the class
   (`G1`/`G3`/`O1`/`G2`...). Clusters of the same class in the same subsystem are variant seeds.
3. PV backends are where R1 applies: a malicious or compromised driver domain controls part of the
   guest's environment, so `E*` classes become valid for frontends (direction `IN` towards the guest).
4. Follow Xen's embargo and pre-disclosure process for new findings [2].
5. KB: `kbq.py variants <XSA-id>` in the `sandbox-vuln-kb` skill once the XSA cache is loaded.

## B. KVM API map (host side)

The KVM API is a set of ioctls on three fd levels: system (`/dev/kvm`), VM and vCPU [3]. A user-space VMM
creates VMs, assigns memory and vCPUs, and handles MMIO/PIO exits that KVM forwards [3][4]. Hunting
consequences:

| Surface | Who is untrusted | What to check |
|---|---|---|
| vCPU run loop and exit reasons | guest | each exit reason handled by the VMM validates guest-supplied data once (`O1`) |
| In-kernel emulation (interrupt controllers, nested virt, instruction emulation) | guest | state-machine completeness (`G3`); nested is on by default unless disabled [4] |
| Memory slots and dirty logging | VMM (trusted) but driven by guest behaviour | teardown and resize while vCPUs run (`L4`) |
| ioctl surface | local host user with `/dev/kvm` access | fuzz with syzkaller descriptions [5][6] |

## C. NIST SP 800-125 as a deployment baseline

NIST SP 800-125 is the NIST guide to security for full virtualisation technologies [7]. Use it as a
checklist source for deployment-side (`P4`) findings: hypervisor hardening, restricting and auditing
management interfaces, guest OS hardening, and planning virtualisation security over the lifecycle.
Map every deviation you find to a CBSS `P4` finding with `BR:I` unless the default configuration is
affected (`BR:P`).

## D. MicroVM design review checklist (Firecracker-style)

Firecracker's public design pairs a deliberately small device model with a jailer and seccomp as a second
line of defence [8][9]. Cloud Hypervisor similarly targets minimal emulation, runs on KVM or the Microsoft
Hypervisor (MSHV), supports vhost-user device offload, snapshot/restore and live migration [10].

| Question | Evidence to collect | Class if it fails |
|---|---|---|
| Which devices exist? Any legacy emulation? | VMM device list | `I1` surface growth |
| Does each VMM thread have its own seccomp filter, and are filters the documented ones? | live `/proc/<tid>/status` + filter dump [11] | `P4` |
| Are helpers (file sharing, vsock relays, proxies) jailed like the VMM? | process tree, namespaces [12] | `P4`, `A2` |
| Do helpers resolve guest paths atomically? | code review for `openat2` with `RESOLVE_IN_ROOT` [13] | `G2`, `O1` |
| Is the API socket reachable only by the orchestrator? | socket ownership and mode | `G5` |
| Are snapshots restored into fresh identity (RNG, keys, tokens)? | clone-twice-and-diff | `L2` |
| Is vhost-user treated as a boundary? (QEMU says it is not [14]) | deployment threat model | `P3` |

## E. Reporting scope pitfalls (QEMU)

QEMU's policy [14] excludes: TCG/non-virtualisation use; non-listed machine types; vhost-user/vfio-user
backend crashes of QEMU; unbounded memory allocation; guest-root-only aborts; migration/snapshot load
failures where the source still works; and nested-virt L2-to-L0 flaws with PCI assignment from the guest
kernel. Reframe or downgrade such findings before filing (CBSS `TM:E` or `OL:V`).

## Sources

1. https://xenbits.xen.org/xsa/
2. https://xenproject.org/developers/security-policy/
3. https://docs.kernel.org/virt/kvm/api.html
4. https://googleprojectzero.blogspot.com/2021/06/an-epyc-escape-case-study-of-kvm.html
5. https://github.com/google/syzkaller
6. https://github.com/google/syzkaller/blob/master/docs/syscall_descriptions.md
7. https://csrc.nist.gov/pubs/sp/800/125/final
8. https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md
9. https://www.usenix.org/conference/nsdi20/presentation/agache
10. https://github.com/cloud-hypervisor/cloud-hypervisor
11. https://docs.kernel.org/userspace-api/seccomp_filter.html
12. https://man7.org/linux/man-pages/man7/namespaces.7.html
13. https://man7.org/linux/man-pages/man2/openat2.2.html
14. https://www.qemu.org/docs/master/system/security.html
