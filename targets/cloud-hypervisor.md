# Cloud Hypervisor Profile

- Profile revision: `3b82750671385e10012ebf89ea92910aa5738477` (shallow clone).
- Isolation class: `vmm`. Load the [VMM assurance skill](../.github/skills/sandbox-vmm-assurance/SKILL.md).
- Role: general-purpose Rust VMM on KVM or MSHV with PCI, VFIO, vhost-user,
  live migration and confidential-VM features. A [Kata](kata-containers.md) hypervisor option.

## Required Inputs

- [Threat model](../../cloud-hypervisor/docs/threat-model.md): explicit trusted
  inputs (management API, snapshots, migration peers, backing files when enabled)
  and out-of-scope classes. Read it before classifying any finding.
- [SECURITY.md](../../cloud-hypervisor/SECURITY.md), [fuzzing](../../cloud-hypervisor/docs/fuzzing.md),
  [testing](../../cloud-hypervisor/docs/testing.md).

## Deciding Sources

| Area | Start here |
|---|---|
| Seccomp filters | [vmm/src/seccomp_filters.rs](../../cloud-hypervisor/vmm/src/seccomp_filters.rs), [virtio-devices/src/seccomp_filters.rs](../../cloud-hypervisor/virtio-devices/src/seccomp_filters.rs) |
| Landlock | [vmm/src/landlock.rs](../../cloud-hypervisor/vmm/src/landlock.rs) |
| API (HTTP, D-Bus) | [vmm/src/api](../../cloud-hypervisor/vmm/src/api) |
| Disk formats | [block/src/formats](../../cloud-hypervisor/block/src/formats) (`qcow`, `raw`, `vhd`, `vhdx`, `vmdk`) |
| Virtio devices | [virtio-devices](../../cloud-hypervisor/virtio-devices) |
| PCI and VFIO | [pci/src](../../cloud-hypervisor/pci/src) |
| Migration | [vm-migration](../../cloud-hypervisor/vm-migration) |

## Attacker Tiers

Guest kernel, guest userspace with an assigned device, disk image supplier,
migration network peer (trusted by design), management API caller (trusted).

## Trust Assumptions to Verify

The threat model treats management interfaces, snapshots and migration peers as
trusted and documents limits such as no decompression-bomb protection and
backing files trusted only when enabled. Treat these as assumptions and report
products that expose them to untrusted parties as configuration hazards.

## Backends and Hardware

KVM and MSHV; x86_64 and aarch64 (riscv64 experimental). Feature-gated SEV-SNP,
TDX and IGVM. VFIO and vfio-user device assignment. Record features compiled in.

## Native Tests and Fuzzing

- 27 libFuzzer targets in [fuzz/fuzz_targets](../../cloud-hypervisor/fuzz/fuzz_targets)
  (virtio devices, disk formats, HTTP API, x86 emulator and others).
- Integration tests through [scripts/dev_cli.sh](../../cloud-hypervisor/scripts/dev_cli.sh);
  read the testing doc for selectors. Requires a KVM lab.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| cloud-hypervisor-IMG-001 | P0 | Untrusted qcow2/vhdx/vmdk images cannot open backing files unless explicitly allowed. | `block/src/formats` |
| cloud-hypervisor-VQ-001 | P0 | Malformed virtio queues and descriptors are bounded in every device. | `virtio-devices`, fuzz targets |
| cloud-hypervisor-EMU-001 | P0 | Instruction emulation cannot be driven to out-of-bounds host access. | x86 emulator, `x86emul` fuzz target |
| cloud-hypervisor-SEC-001 | P0 | Per-thread seccomp and Landlock apply before guest execution and cover device threads. | `seccomp_filters.rs`, `landlock.rs` |
| cloud-hypervisor-PCI-001 | P1 | PCI config space and BAR handling reject out-of-range guest accesses. | `pci/src` |
| cloud-hypervisor-VFS-001 | P1 | Shared filesystems stay rooted in their configured directory. | virtio-fs and vhost-user frontends |
| cloud-hypervisor-API-001 | P1 | API requests are validated; malformed bodies fail without VMM state corruption. | `vmm/src/api`, `http_api` fuzz target |
| cloud-hypervisor-CVM-001 | P2 | Confidential-VM paths keep private memory inaccessible to the host as documented. | SEV-SNP and TDX code |

## Evidence Gaps

Shallow history. MSHV and confidential-VM paths need specific hardware. VFIO
cases need IOMMU-capable hosts and separate authorization.
