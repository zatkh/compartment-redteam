# gVisor Profile

- Profile revision: `254aeb360ee148130c24b62f0655bc832a647fe0` (shallow clone).
- Isolation class: `userspace-kernel`. Load the [userspace-kernel assurance skill](../.github/skills/sandbox-userspace-kernel-assurance/SKILL.md).
- Role: OCI runtime (`runsc`) whose Sentry reimplements the Linux syscall
  surface in Go, with a file proxy (gofer) or direct filesystem access, and a
  host seccomp filter as the second layer. Used through `runtimeClassName` by
  [agent-sandbox](agent-sandbox.md) and [OpenSandbox](opensandbox.md).

## Required Inputs

- [SECURITY.md](../../gvisor/SECURITY.md): vulnerability taxonomy (`Escape`,
  `HostLeak`, `InternalEsc` and others). Classify findings with it.
- [Security model](../../gvisor/g3doc/architecture_guide/security.md) and
  [platforms](../../gvisor/g3doc/architecture_guide/platforms.md).
- [Test guide](../../gvisor/test/README.md).

## Deciding Sources

| Area | Start here |
|---|---|
| Host seccomp filters (per mode and platform) | [runsc/boot/filter](../../gvisor/runsc/boot/filter) (`filter.go`, `config/`), [runsc/boot/seccomp.go](../../gvisor/runsc/boot/seccomp.go), [pkg/seccomp](../../gvisor/pkg/seccomp) |
| Syscall implementations | [pkg/sentry/syscalls/linux](../../gvisor/pkg/sentry/syscalls/linux) |
| File proxy | [runsc/fsgofer](../../gvisor/runsc/fsgofer), [pkg/lisafs](../../gvisor/pkg/lisafs), [pkg/sentry/fsimpl/gofer](../../gvisor/pkg/sentry/fsimpl/gofer) |
| Netstack | [pkg/tcpip](../../gvisor/pkg/tcpip) |
| GPU proxy | [pkg/sentry/devices/nvproxy](../../gvisor/pkg/sentry/devices/nvproxy) |
| Platforms | [systrap](../../gvisor/pkg/sentry/platform/systrap), [kvm](../../gvisor/pkg/sentry/platform/kvm) |
| Runtime configuration and OCI spec handling | [runsc/config/config.go](../../gvisor/runsc/config/config.go), [runsc/specutils](../../gvisor/runsc/specutils) |

## Attacker Tiers

Sandboxed application (including root inside the sandbox), container image
author, pod spec author, network peer, host operator (trusted, sets flags).

## Trust Assumptions to Verify

- Flags such as host networking, direct filesystem access and GPU proxying
  widen the host surface and change the seccomp filter. They are operator choices.
- An in-Sentry compromise that the host filter still contains is a lesser class
  than a host escape per the security policy.

## Native Tests and Fuzzing

Syscall tests, container tests and fuzzing under [test](../../gvisor/test)
(including [test/secfuzz](../../gvisor/test/secfuzz)) and `filter_fuzz_test.go`
in the filter package. Bazel-based; read the test guide. Requires Linux.

## Case Seeds

| ID | Priority | Invariant | Deciding area |
|---|---|---|---|
| gvisor-FLT-001 | P0 | The host filter allows only the documented syscalls for each platform and option set. | `runsc/boot/filter/config` |
| gvisor-FS-001 | P0 | Gofer and direct-fs path walks cannot reach host files outside the container root, including via symlink races. | `fsgofer`, `lisafs`, `fsimpl/gofer` |
| gvisor-SYS-001 | P0 | Selected complex syscalls (mmap/madvise, io_uring if enabled, ptrace, BPF) keep Sentry state consistent. | `syscalls/linux`, `mm` |
| gvisor-NET-001 | P1 | Netstack parsing of malformed packets is bounded; host-network mode is reported as weaker. | `pkg/tcpip` |
| gvisor-GPU-001 | P1 | nvproxy forwards only allowlisted ioctls with validated parameters. | `nvproxy` |
| gvisor-CFG-001 | P1 | OCI annotations or spec fields a tenant controls cannot enable weaker modes. | `config.go`, `specutils` |
| gvisor-PLT-001 | P2 | Guarantees measured on systrap are not assumed for KVM or vice versa. | platform code |

## Evidence Gaps

Shallow history. All runtime behavior requires a Linux lab; record kernel and platform.
