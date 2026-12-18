---
name: sandbox-userspace-kernel-assurance
description: "Use for userspace-kernel and library-OS targets (gVisor Sentry/Gofer, LiteBox shims and platforms): syscall emulation, host syscall filters, file-proxy protocols, netstack, platform backends, GPU proxies and binary rewriting."
user-invocable: false
---

# Userspace Kernel and Library OS Assurance

The application's syscalls are untrusted input to a reimplemented kernel. The
security argument is usually layered: the emulated kernel, then a host-side
filter (seccomp, namespaces) that limits what a compromised emulator can do.
Evaluate each layer separately and record which one decides each case.

Knowledge base: use section 3 of the [hunt playbooks](../sandbox-vuln-kb/reference/hunt-playbooks.md)
and seed variants for the `syscall`, `procfs-mount`, `io-uring`, `gpu-ioctl`
and `container-hooks` interfaces.

## Source Map

1. **Syscall entry**: how application syscalls reach the emulator (seccomp trap,
   KVM, ptrace, binary rewriting, shim library) and what happens for
   unimplemented or partially implemented syscalls and flags.
2. **Host filter**: the seccomp or equivalent allowlist applied to the emulator
   and helpers, argument filters, and every runtime flag or platform that
   widens it (for example host networking, direct filesystem access, GPU proxy).
3. **File access**: the protocol between emulator and file proxy (for example a
   gofer or a direct-host mode), path walking, symlink and mount handling,
   descriptor donation, and the host-side root of the proxy.
4. **Networking**: emulated netstack versus host network passthrough, raw and
   packet sockets, and how policy is applied in each mode.
5. **Device and accelerator proxies**: ioctl allowlists, buffer and handle
   validation, and the driver attack surface they expose.
6. **Platform backends**: per-platform guarantees (Linux userland, kernel mode,
   Windows userland, VBS or TEE hosts) and which isolation each actually relies on.
7. **Runtime configuration**: OCI spec fields, annotations and CLI flags that
   change isolation, and whether untrusted tenants can set them.

## Case Families

| Family | Invariant to test | Typical oracle |
|---|---|---|
| UK-01 Syscall semantics | Unsupported or malformed syscalls fail closed without corrupting emulator state. | Native syscall tests; errno and emulator liveness. |
| UK-02 Host filter | The emulator cannot issue host syscalls outside its documented allowlist in each mode. | Filter source per platform and flag; lab measurement of installed filter. |
| UK-03 File proxy | Paths, symlinks and renames cannot reach host files outside the configured root. | Canary outside root stays unread; proxy path-walk source. |
| UK-04 Netstack | Packet parsing and socket options are bounded; host-network mode is labeled as weaker. | Existing fuzzers and tests; mode recorded per case. |
| UK-05 Device proxy | Proxied ioctls and buffers are validated against an allowlist. | Allowlist source and tests; rejected unknown command. |
| UK-06 Mode downgrade | Flags and annotations that weaken isolation are reachable only by trusted operators. | Who can set them; admission or runtime validation. |
| UK-07 Platform parity | Guarantees claimed for one platform backend are not assumed for another. | Per-platform capability matrix. |
| UK-08 Binary rewriting | Rewritten binaries cannot bypass the shim through unrewritten, generated or JIT code. | Rewriter coverage source; fallback handling. |
| UK-09 Alternate entry paths | io_uring, vDSO, signal delivery and other non-syscall paths are filtered or emulated like syscalls. | Enumerate entry paths in source; compare with the filter. |

## Rules

- An exploit of the emulator that remains inside the host filter is a weaker
  result than a host escape; the target's security policy often defines this
  distinction. Use the target's own vulnerability taxonomy when it exists.
- Host-network, direct-host-file and accelerator modes have different
  guarantees. Never report a default-mode pass for a non-default mode.
- Record kernel version, platform and flags for every runtime case. Source
  review on Windows cannot validate Linux seccomp or KVM platform behavior.
