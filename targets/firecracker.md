# Firecracker Profile

- Profile revision: `25c7a8a8699aeefe9ab12c63ab453bd72c6bee8c` (shallow clone).
- Isolation class: `vmm`. Load the [VMM assurance skill](../.github/skills/sandbox-vmm-assurance/SKILL.md).
- Role: single-guest KVM microVM monitor with a separate jailer. Products such as
  [e2b-runtime](e2b-runtime.md) and [Kata](kata-containers.md) embed it.

## Required Inputs

- [SECURITY.md](../../firecracker/SECURITY.md) and [design](../../firecracker/docs/design.md):
  threat containment and the trust split between guest, VMM and host.
- [Jailer](../../firecracker/docs/jailer.md), [seccomp](../../firecracker/docs/seccomp.md)
  and [production host setup](../../firecracker/docs/prod-host-setup.md): which
  protections are Firecracker's and which belong to the operator.
- [Snapshot support](../../firecracker/docs/snapshotting/snapshot-support.md) and
  [MMDS docs](../../firecracker/docs/mmds): trust of snapshot files and the
  guest-facing metadata service.
- [Fuzzing](../../firecracker/docs/fuzzing.md) and [formal verification](../../firecracker/docs/formal-verification.md).

## Deciding Sources

| Area | Start here |
|---|---|
| Jailer: chroot, namespaces, cgroups, privilege drop | [src/jailer/src/main.rs](../../firecracker/src/jailer/src/main.rs), [env.rs](../../firecracker/src/jailer/src/env.rs), [cgroup.rs](../../firecracker/src/jailer/src/cgroup.rs) |
| Per-thread seccomp | [src/firecracker/src/seccomp.rs](../../firecracker/src/firecracker/src/seccomp.rs), [resources/seccomp](../../firecracker/resources/seccomp) |
| API surface | [swagger/firecracker.yaml](../../firecracker/src/firecracker/swagger/firecracker.yaml), [rpc_interface.rs](../../firecracker/src/vmm/src/rpc_interface.rs) |
| Virtio queues and devices | [devices/virtio](../../firecracker/src/vmm/src/devices/virtio) (`queue.rs`, `iovec.rs`, `block`, `net`, `vsock`, `balloon`, `pmem`, `mem`, `rng`, `vhost_user.rs`) |
| Guest memory | [vstate](../../firecracker/src/vmm/src/vstate) |
| MMDS | [src/vmm/src/mmds](../../firecracker/src/vmm/src/mmds), [dumbo](../../firecracker/src/vmm/src/dumbo) |
| Snapshots | [persist.rs](../../firecracker/src/vmm/src/persist.rs), [snapshot](../../firecracker/src/vmm/src/snapshot) |
| Rate limiting | [rate_limiter](../../firecracker/src/vmm/src/rate_limiter) |

## Attacker Tiers

Guest kernel (primary), guest userspace, API caller (trusted by design),
snapshot/image supplier (trusted by design), local host user able to reach the
API socket or jail directory.

## Trust Assumptions to Verify

- The API socket has no authentication; filesystem permissions are the control.
- Snapshot files and kernel/rootfs paths are trusted inputs from the operator.
- Network egress filtering, host cgroup sizing and CPU mitigations are operator
  responsibilities described in production host setup.

## Backends and Hardware

KVM only; x86_64 and aarch64 (check docs for other architectures). No
confidential-computing memory protection. Record the CPU template and host
kernel for every runtime case.

## Native Tests and Fuzzing

- Integration security tests in [tests/integration_tests/security](../../firecracker/tests/integration_tests/security)
  (`test_jail.py`, `test_seccomp.py`, `test_custom_seccomp.py`, `test_vulnerabilities.py`, `test_sec_audit.py`).
- Test entry point is [tools/devtool](../../firecracker/tools/devtool); read its
  help and the testing docs for exact selectors. It builds containers and needs
  a KVM host, so it requires lab mode.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| firecracker-VQ-001 | P0 | Descriptor chains with loops, overflowing lengths or invalid addresses are rejected without VMM crash. | `queue.rs`, `iovec.rs` |
| firecracker-DEV-001 | P0 | Block, vsock and pmem backends never reach host files beyond the configured backing file or socket. | device backends |
| firecracker-JAIL-001 | P0 | Every jailer step that fails aborts launch; no fallback runs Firecracker unjailed. | `jailer/src/main.rs` error paths |
| firecracker-SEC-001 | P0 | Seccomp filters are installed on API, VMM and vCPU threads before guest code runs. | `seccomp.rs`, thread start order |
| firecracker-MMDS-001 | P1 | MMDS parsing is bounded and the token mode prevents unintended access from guest userspace. | `mmds`, `dumbo` |
| firecracker-SNAP-001 | P1 | Restored or cloned guests do not share entropy or identity unless documented. | `persist.rs`, snapshot docs |
| firecracker-RL-001 | P2 | Rate limiters bound guest-driven I/O within configuration. | `rate_limiter` |
| firecracker-VU-001 | P1 | vhost-user backends are treated as trusted and documented as such. | `vhost_user.rs` |

## Evidence Gaps

Shallow history prevents patch archaeology. Seccomp behavior, jailer cgroup
handling and device emulation under load need a Linux KVM lab.
